#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical contract, versioned checksummed binary wire
//! envelope (`FSSCDC01`), strict sorted-key JSON codec, self-binding cryptographic digest
//! sealer/verifier, and outcome/effect preservation compatibility verifier for
//! `SCHEMA-CANCEL-DRAIN-001` (`fss.cancellation_drain_certificate.v1`).
//!
//! Semantic plane: `"authority"` (runtime evidence). A cancellation drain certificate records
//! bounded `request -> drain -> finalize` quiescence or honest indeterminacy evidence only; it
//! NEVER grants effect authority (`grants_effect_authority() == false`).
//!
//! Compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-CANCEL-DRAIN-001`):
//! "terminal/indeterminate outcome and outstanding effects preserved".

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::decision_card_v1::{DecisionCardError, EvidenceAnchorRecordV1};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};

/// Magic 8-byte header for canonical `CancellationDrainCertificateV1` binary wire envelopes.
pub const CANCEL_DRAIN_CERT_WIRE_MAGIC: [u8; 8] = *b"FSSCDC01";
/// Current format version for `CancellationDrainCertificateV1` binary wire envelopes.
pub const CANCEL_DRAIN_CERT_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `CancellationDrainCertificateV1` binary wire bytes (4 MiB).
pub const MAX_CANCEL_DRAIN_WIRE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte length of `regionId`, `requestId`, `clockBasis`, `regime`, child IDs, effect IDs,
/// and `certificateDigest` (`schemas/cancellation_drain_certificate.v1.json`).
pub const MAX_CANCEL_DRAIN_SHORT_BYTES: usize = 256;
/// Maximum byte length of `uncertaintyReason` and each `reasonChain` entry.
pub const MAX_CANCEL_DRAIN_LONG_BYTES: usize = 1024;
/// Maximum entries in `reasonChain`.
pub const MAX_CANCEL_DRAIN_REASON_CHAIN: usize = 256;
/// Maximum entries in `potentialSamples` (`schemas/cancellation_drain_certificate.v1.json`).
pub const MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES: usize = 100_000;
/// Maximum entries in each of `completedChildren`, `abandonedChildren`, and `outstandingEffects`.
pub const MAX_CANCEL_DRAIN_CHILDREN: usize = 65_536;

/// Typed error returned by `CancellationDrainCertificateV1` validation, codecs, self-digest
/// verification, and outcome/effect preservation checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CancellationDrainCertificateError {
    /// Binary wire header magic did not match `FSSCDC01`.
    BadMagic([u8; 8]),
    /// Binary wire format version is unsupported.
    UnsupportedVersion(u32),
    /// Binary wire envelope was truncated before header, payload, or trailing checksum.
    Truncated,
    /// Trailing unconsumed bytes followed the declared wire payload.
    TrailingBytes,
    /// Wire envelope exceeded `MAX_CANCEL_DRAIN_WIRE_BYTES`.
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Trailing domain-separated SHA-256 wire checksum failed verification.
    ChecksumMismatch,
    /// JSON `schema` field did not equal `fss.cancellation_drain_certificate.v1`.
    SchemaMismatch {
        /// Expected canonical schema identity.
        expected: &'static str,
        /// Observed schema string.
        observed: String,
    },
    /// Embedded `certificateDigest` does not match the canonical self-digest of the certificate
    /// body under `SCHEMA-DOMAIN-CANCELLATION-DRAIN-CERTIFICATE-001`.
    CertificateDigestMismatch {
        /// Computed canonical body digest.
        expected: String,
        /// Recorded `certificateDigest` value.
        observed: String,
    },
    /// Outcome contradicts `abandonedChildren` or `outstandingEffects` (for example claiming
    /// `completed` or `cancelled` while children were abandoned or effects remain outstanding).
    InconsistentOutcome(String),
    /// Structural JSON, regex, bound, uniqueness, disjointness, or timestamp interval violation.
    MalformedPayload(String),
    /// Compatibility rule violation: terminal/indeterminate outcome or outstanding effects drifted
    /// across replay/re-attestation (`ERR-QUIESCENCE-001`).
    CompatibilityViolation(String),
    /// Underlying canonical/contract codec error.
    Contract(ContractError),
}

impl CancellationDrainCertificateError {
    /// Stable diagnostic error identity from `registries/ERRORS.md`.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::Oversized { .. }
            | Self::SchemaMismatch { .. } => "ERR-SCHEMA-UNSUPPORTED-001",
            Self::ChecksumMismatch | Self::CertificateDigestMismatch { .. } => {
                "ERR-NEG-CHECKSUM-MISMATCH-001"
            }
            Self::InconsistentOutcome(_)
            | Self::MalformedPayload(_)
            | Self::CompatibilityViolation(_)
            | Self::Contract(_) => "ERR-QUIESCENCE-001",
        }
    }

    /// Typed recovery classification for callers handling drain certificate failures.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::CompatibilityViolation(_) => RecoveryClass::RebaseRequired,
            Self::BadMagic(_)
            | Self::UnsupportedVersion(_)
            | Self::Truncated
            | Self::TrailingBytes
            | Self::Oversized { .. }
            | Self::ChecksumMismatch
            | Self::SchemaMismatch { .. }
            | Self::CertificateDigestMismatch { .. }
            | Self::InconsistentOutcome(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for CancellationDrainCertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(m) => {
                write!(f, "invalid cancellation drain certificate magic: {m:?}")
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported cancellation drain certificate version: {v}")
            }
            Self::Truncated => write!(f, "truncated cancellation drain certificate wire envelope"),
            Self::TrailingBytes => {
                write!(f, "trailing bytes in cancellation drain certificate wire")
            }
            Self::Oversized { limit, actual } => {
                write!(
                    f,
                    "cancellation drain certificate wire {actual} exceeds {limit}"
                )
            }
            Self::ChecksumMismatch => {
                write!(f, "cancellation drain certificate wire checksum mismatch")
            }
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "cancellation drain certificate schema mismatch: expected {expected}, observed {observed}"
            ),
            Self::CertificateDigestMismatch { expected, observed } => write!(
                f,
                "cancellation drain certificate self-digest mismatch: expected {expected}, observed {observed}"
            ),
            Self::InconsistentOutcome(msg) => {
                write!(f, "inconsistent cancellation drain outcome: {msg}")
            }
            Self::MalformedPayload(msg) => {
                write!(f, "malformed cancellation drain certificate: {msg}")
            }
            Self::CompatibilityViolation(msg) => {
                write!(
                    f,
                    "cancellation drain certificate compatibility violation: {msg}"
                )
            }
            Self::Contract(err) => write!(f, "contract error: {err}"),
        }
    }
}

impl Error for CancellationDrainCertificateError {}

impl From<ContractError> for CancellationDrainCertificateError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Complete five-variant terminal drain outcome enum from
/// `schemas/cancellation_drain_certificate.v1.json`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CancelDrainOutcomeV1 {
    /// Region was cancelled and drained cooperatively with zero abandoned children or outstanding
    /// unreconciled effects.
    Cancelled,
    /// Region completed naturally and drained cleanly with zero abandoned children or outstanding
    /// unreconciled effects.
    Completed,
    /// Region failed; every failed/outstanding detail remains explicit.
    Failed,
    /// One or more owned tasks panicked during execution or drain.
    Panicked,
    /// Honest indeterminate state: drain deadline expired, non-cooperative children remained
    /// abandoned, or effects remain unreconciled.
    Indeterminate,
}

impl CancelDrainOutcomeV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Panicked => "panicked",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Parses an outcome from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "cancelled" => Some(Self::Cancelled),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "panicked" => Some(Self::Panicked),
            "indeterminate" => Some(Self::Indeterminate),
            _ => None,
        }
    }

    /// Returns `true` iff this outcome claims clean quiescence (`completed` or `cancelled`).
    #[must_use]
    pub const fn claims_clean_quiescence(self) -> bool {
        matches!(self, Self::Completed | Self::Cancelled)
    }
}

impl CanonicalEncode for CancelDrainOutcomeV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for CancelDrainOutcomeV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Bounded interval timestamp when cancellation was requested
/// (`schemas/cancellation_drain_certificate.v1.json#/properties/requestedAt`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancelDrainTimestampV1 {
    /// Lower bound of request time in nanoseconds (`earliest_ns <= latest_ns`).
    pub earliest_ns: i64,
    /// Upper bound of request time in nanoseconds (`earliest_ns <= latest_ns`).
    pub latest_ns: i64,
    /// Clock basis identity (`1..=256`, e.g. `virtual_lab_clock`, `host_monotonic`).
    pub clock_basis: String,
    /// Optional explicit reason for non-zero clock uncertainty (`<= 1024`).
    pub uncertainty_reason: Option<String>,
}

impl CancelDrainTimestampV1 {
    /// Validates interval ordering (`earliest_ns <= latest_ns`), `clock_basis`, and optional
    /// `uncertainty_reason` bounds.
    pub fn validate(&self) -> Result<(), CancellationDrainCertificateError> {
        if self.earliest_ns > self.latest_ns {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!(
                    "requestedAt.earliestNs ({}) > latestNs ({})",
                    self.earliest_ns, self.latest_ns
                ),
            ));
        }
        check_nonempty_str(
            &self.clock_basis,
            MAX_CANCEL_DRAIN_SHORT_BYTES,
            "requestedAt.clockBasis",
        )?;
        if let Some(reason) = &self.uncertainty_reason
            && (reason.len() > MAX_CANCEL_DRAIN_LONG_BYTES || has_forbidden_char(reason))
        {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                "requestedAt.uncertaintyReason violates length or character bounds".to_owned(),
            ));
        }
        Ok(())
    }
}

impl CanonicalEncode for CancelDrainTimestampV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.earliest_ns.cast_unsigned());
        encoder.u64(self.latest_ns.cast_unsigned());
        encoder.text(&self.clock_basis);
        match &self.uncertainty_reason {
            Some(reason) => {
                encoder.bool(true);
                encoder.text(reason);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for CancelDrainTimestampV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let earliest_ns = decoder.u64()?.cast_signed();
        let latest_ns = decoder.u64()?.cast_signed();
        let cb_str = decoder.text()?;
        if cb_str.trim().is_empty() || cb_str.len() > MAX_CANCEL_DRAIN_SHORT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let clock_basis = cb_str.to_owned();
        let uncertainty_reason = if decoder.bool()? {
            let ur = decoder.text()?;
            if ur.len() > MAX_CANCEL_DRAIN_LONG_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            Some(ur.to_owned())
        } else {
            None
        };
        let ts = Self {
            earliest_ns,
            latest_ns,
            clock_basis,
            uncertainty_reason,
        };
        ts.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(ts)
    }
}

/// One Lyapunov / drain-progress potential sample recorded during drain
/// (`schemas/cancellation_drain_certificate.v1.json#/properties/potentialSamples/items`).
#[derive(Clone, Debug)]
pub struct DrainPotentialSampleV1 {
    /// Sample timestamp in nanoseconds.
    pub time_ns: i64,
    /// Non-negative finite drain potential value (e.g. remaining active tasks/obligations).
    pub value: f64,
    /// Drain regime tag (`1..=256`, e.g. `draining`, `quiescent`, `deadline_exceeded`).
    pub regime: String,
}

impl PartialEq for DrainPotentialSampleV1 {
    fn eq(&self, other: &Self) -> bool {
        self.time_ns == other.time_ns
            && canonical_f64_bits(self.value) == canonical_f64_bits(other.value)
            && self.regime == other.regime
    }
}

impl Eq for DrainPotentialSampleV1 {}

impl DrainPotentialSampleV1 {
    /// Validates finite non-negative potential `value` and `regime` bounds.
    pub fn validate(&self, idx: usize) -> Result<(), CancellationDrainCertificateError> {
        if !self.value.is_finite() || self.value < 0.0 {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!("potentialSamples[{idx}].value must be finite and >= 0"),
            ));
        }
        check_nonempty_str(
            &self.regime,
            MAX_CANCEL_DRAIN_SHORT_BYTES,
            &format!("potentialSamples[{idx}].regime"),
        )?;
        Ok(())
    }
}

impl CanonicalEncode for DrainPotentialSampleV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.time_ns.cast_unsigned());
        encoder.u64(canonical_f64_bits(self.value));
        encoder.text(&self.regime);
    }
}

impl CanonicalDecode for DrainPotentialSampleV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let time_ns = decoder.u64()?.cast_signed();
        let bits = decoder.u64()?;
        let value = f64::from_bits(bits);
        if !value.is_finite() || value < 0.0 {
            return Err(ContractError::InvalidIdentifier);
        }
        if value == 0.0 && bits != 0.0_f64.to_bits() {
            return Err(ContractError::NonCanonicalOrdering);
        }
        let regime_str = decoder.text()?;
        if regime_str.trim().is_empty() || regime_str.len() > MAX_CANCEL_DRAIN_SHORT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let sample = Self {
            time_ns,
            value,
            regime: regime_str.to_owned(),
        };
        sample
            .validate(0)
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(sample)
    }
}

/// Canonical machine contract owning `SCHEMA-CANCEL-DRAIN-001`
/// (`fss.cancellation_drain_certificate.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CancellationDrainCertificateV1 {
    /// Drained region identifier (`1..=256`).
    pub region_id: String,
    /// Cancellation / drain request identifier (`1..=256`).
    pub request_id: String,
    /// Bounded interval timestamp when cancellation was requested.
    pub requested_at: CancelDrainTimestampV1,
    /// Ordered causal cancellation reason chain (`1..=256` entries, each `1..=1024`).
    pub reason_chain: Vec<String>,
    /// Bounded Lyapunov drain-progress samples (`0..=100_000`).
    pub potential_samples: Vec<DrainPotentialSampleV1>,
    /// Unique child identifiers that ended before drain closure (`0..=65_536`).
    pub completed_children: Vec<String>,
    /// Unique child identifiers stranded/abandoned at drain closure (`0..=65_536`, disjoint from
    /// `completed_children`).
    pub abandoned_children: Vec<String>,
    /// Unique outstanding unreconciled effect/obligation IDs (`0..=65_536`).
    pub outstanding_effects: Vec<String>,
    /// Optional last authoritative [`EvidenceAnchorRecordV1`] (`fss.evidence_anchor.v1`).
    pub last_authority_anchor: Option<EvidenceAnchorRecordV1>,
    /// Five-valued terminal drain outcome.
    pub terminal_outcome: CancelDrainOutcomeV1,
    /// Self-binding certificate digest (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub certificate_digest: String,
}

impl CancellationDrainCertificateV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-CANCEL-DRAIN-001`).
    pub const SCHEMA: &'static str = "fss.cancellation_drain_certificate.v1";
    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-CANCELLATION-DRAIN-CERTIFICATE-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.cancellation_drain_certificate.record.v1";

    /// A cancellation drain certificate is runtime evidence only and NEVER grants effect
    /// authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Computes the canonical SHA-256 self-digest over all 11 body fields (excluding
    /// `certificate_digest` itself) under `SCHEMA-DOMAIN-CANCELLATION-DRAIN-CERTIFICATE-001`.
    pub fn compute_certificate_digest(
        &self,
    ) -> Result<ContentDigest, CancellationDrainCertificateError> {
        self.validate_body()?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.canonical.v1");
        encoder.text(Self::DIGEST_DOMAIN);
        self.encode_body_canonical(&mut encoder);
        Ok(ContentDigest::sha256(&encoder.finish()))
    }

    /// Seals `self.certificate_digest` with the canonical SHA-256 self-digest of the body fields
    /// and validates every contract invariant.
    pub fn sealed(mut self) -> Result<Self, CancellationDrainCertificateError> {
        let digest = self.compute_certificate_digest()?;
        self.certificate_digest = digest.to_text();
        self.validate()?;
        Ok(self)
    }

    /// Verifies all schema invariants AND that `self.certificate_digest` equals the recomputed
    /// canonical self-digest under `SCHEMA-DOMAIN-CANCELLATION-DRAIN-CERTIFICATE-001`.
    pub fn verify_self_digest(&self) -> Result<(), CancellationDrainCertificateError> {
        self.validate()?;
        let expected = self.compute_certificate_digest()?.to_text();
        if self.certificate_digest != expected {
            return Err(
                CancellationDrainCertificateError::CertificateDigestMismatch {
                    expected,
                    observed: self.certificate_digest.clone(),
                },
            );
        }
        Ok(())
    }

    /// Validates all 12 schema fields, bounds, uniqueness/disjointness, anchor validity, and
    /// outcome/quiescence consistency.
    pub fn validate(&self) -> Result<(), CancellationDrainCertificateError> {
        self.validate_body()?;
        if !is_lower_token(&self.certificate_digest) {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!(
                    "certificateDigest '{}' fails ^[a-z0-9][a-z0-9:+._-]{{7,255}}$",
                    self.certificate_digest
                ),
            ));
        }
        Ok(())
    }

    fn validate_body(&self) -> Result<(), CancellationDrainCertificateError> {
        check_nonempty_str(&self.region_id, MAX_CANCEL_DRAIN_SHORT_BYTES, "regionId")?;
        check_nonempty_str(&self.request_id, MAX_CANCEL_DRAIN_SHORT_BYTES, "requestId")?;
        self.requested_at.validate()?;

        if self.reason_chain.is_empty() || self.reason_chain.len() > MAX_CANCEL_DRAIN_REASON_CHAIN {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!("reasonChain must have 1..={MAX_CANCEL_DRAIN_REASON_CHAIN} entries"),
            ));
        }
        for (idx, reason) in self.reason_chain.iter().enumerate() {
            check_nonempty_str(
                reason,
                MAX_CANCEL_DRAIN_LONG_BYTES,
                &format!("reasonChain[{idx}]"),
            )?;
        }

        if self.potential_samples.len() > MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES {
            return Err(CancellationDrainCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (idx, sample) in self.potential_samples.iter().enumerate() {
            sample.validate(idx)?;
        }

        let completed_set = validate_unique_short_ids(
            &self.completed_children,
            "completedChildren",
            MAX_CANCEL_DRAIN_CHILDREN,
        )?;
        let abandoned_set = validate_unique_short_ids(
            &self.abandoned_children,
            "abandonedChildren",
            MAX_CANCEL_DRAIN_CHILDREN,
        )?;
        for child in &abandoned_set {
            if completed_set.contains(child) {
                return Err(CancellationDrainCertificateError::MalformedPayload(
                    format!(
                        "child '{child}' appears in both completedChildren and abandonedChildren"
                    ),
                ));
            }
        }
        let _ = validate_unique_short_ids(
            &self.outstanding_effects,
            "outstandingEffects",
            MAX_CANCEL_DRAIN_CHILDREN,
        )?;

        if let Some(anchor) = &self.last_authority_anchor {
            anchor.validate().map_err(|e| {
                CancellationDrainCertificateError::MalformedPayload(format!(
                    "lastAuthorityAnchor invalid: {e}"
                ))
            })?;
        }

        // Strict non-cooperative honesty invariant: clean quiescence (`completed` / `cancelled`)
        // CANNOT be claimed if any child was abandoned or any effect remains outstanding.
        if self.terminal_outcome.claims_clean_quiescence() {
            if !self.abandoned_children.is_empty() {
                return Err(CancellationDrainCertificateError::InconsistentOutcome(
                    format!(
                        "terminalOutcome '{}' forbidden with {} abandonedChildren",
                        self.terminal_outcome.as_str(),
                        self.abandoned_children.len()
                    ),
                ));
            }
            if !self.outstanding_effects.is_empty() {
                return Err(CancellationDrainCertificateError::InconsistentOutcome(
                    format!(
                        "terminalOutcome '{}' forbidden with {} outstandingEffects",
                        self.terminal_outcome.as_str(),
                        self.outstanding_effects.len()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Enforces `SCHEMA-CANCEL-DRAIN-001`'s immutable compatibility rule:
    /// "terminal/indeterminate outcome and outstanding effects preserved".
    ///
    /// A replayed or re-attested certificate for the same `(region_id, request_id)` MUST NOT
    /// silently rewrite `terminal_outcome` (e.g., upgrading `indeterminate` to `completed` or
    /// `cancelled`), drop any `outstanding_effects` or `abandoned_children`, or mutate the
    /// pinned authority anchor or certificate digest.
    pub fn verify_preserved_outcome(
        &self,
        prior: &Self,
    ) -> Result<(), CancellationDrainCertificateError> {
        self.validate()?;
        prior.validate()?;
        if self.region_id != prior.region_id || self.request_id != prior.request_id {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                format!(
                    "region/request identity mismatch: ({}, {}) != ({}, {})",
                    self.region_id, self.request_id, prior.region_id, prior.request_id
                ),
            ));
        }
        if self.terminal_outcome != prior.terminal_outcome {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                format!(
                    "terminalOutcome drifted from '{}' to '{}'",
                    prior.terminal_outcome.as_str(),
                    self.terminal_outcome.as_str()
                ),
            ));
        }
        let prior_effects: BTreeSet<&str> = prior
            .outstanding_effects
            .iter()
            .map(String::as_str)
            .collect();
        let self_effects: BTreeSet<&str> = self
            .outstanding_effects
            .iter()
            .map(String::as_str)
            .collect();
        if self_effects != prior_effects {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                "outstandingEffects drifted across replay/re-attestation".to_owned(),
            ));
        }
        let prior_abandoned: BTreeSet<&str> = prior
            .abandoned_children
            .iter()
            .map(String::as_str)
            .collect();
        let self_abandoned: BTreeSet<&str> =
            self.abandoned_children.iter().map(String::as_str).collect();
        if self_abandoned != prior_abandoned {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                "abandonedChildren drifted across replay/re-attestation".to_owned(),
            ));
        }
        let prior_completed: BTreeSet<&str> = prior
            .completed_children
            .iter()
            .map(String::as_str)
            .collect();
        let self_completed: BTreeSet<&str> =
            self.completed_children.iter().map(String::as_str).collect();
        if self_completed != prior_completed {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                "completedChildren drifted across replay/re-attestation".to_owned(),
            ));
        }
        if self.last_authority_anchor != prior.last_authority_anchor {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                "lastAuthorityAnchor drifted across replay/re-attestation".to_owned(),
            ));
        }
        if self.requested_at != prior.requested_at
            || self.reason_chain != prior.reason_chain
            || self.potential_samples != prior.potential_samples
        {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                "requestedAt, reasonChain, or potentialSamples drifted across replay/re-attestation"
                    .to_owned(),
            ));
        }
        if self.certificate_digest != prior.certificate_digest {
            return Err(CancellationDrainCertificateError::CompatibilityViolation(
                "certificateDigest drifted across replay/re-attestation".to_owned(),
            ));
        }
        Ok(())
    }

    fn encode_body_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.region_id);
        encoder.text(&self.request_id);
        self.requested_at.encode_canonical(encoder);
        encoder.u64(self.reason_chain.len() as u64);
        for reason in &self.reason_chain {
            encoder.text(reason);
        }
        encoder.u64(self.potential_samples.len() as u64);
        for sample in &self.potential_samples {
            sample.encode_canonical(encoder);
        }
        encoder.u64(self.completed_children.len() as u64);
        for child in &self.completed_children {
            encoder.text(child);
        }
        encoder.u64(self.abandoned_children.len() as u64);
        for child in &self.abandoned_children {
            encoder.text(child);
        }
        encoder.u64(self.outstanding_effects.len() as u64);
        for effect in &self.outstanding_effects {
            encoder.text(effect);
        }
        match &self.last_authority_anchor {
            Some(anchor) => {
                encoder.bool(true);
                anchor.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        self.terminal_outcome.encode_canonical(encoder);
    }

    /// Encodes this certificate into its versioned checksummed `FSSCDC01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, CancellationDrainCertificateError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_CANCEL_DRAIN_WIRE_BYTES {
            return Err(CancellationDrainCertificateError::Oversized {
                limit: MAX_CANCEL_DRAIN_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 = u32::try_from(payload.len()).map_err(|_| {
            CancellationDrainCertificateError::Oversized {
                limit: MAX_CANCEL_DRAIN_WIRE_BYTES,
                actual: total_len,
            }
        })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&CANCEL_DRAIN_CERT_WIRE_MAGIC);
        out.extend_from_slice(&CANCEL_DRAIN_CERT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies a `FSSCDC01` binary wire envelope.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CancellationDrainCertificateError> {
        if bytes.len() > MAX_CANCEL_DRAIN_WIRE_BYTES {
            return Err(CancellationDrainCertificateError::Oversized {
                limit: MAX_CANCEL_DRAIN_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(CancellationDrainCertificateError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != CANCEL_DRAIN_CERT_WIRE_MAGIC {
            return Err(CancellationDrainCertificateError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != CANCEL_DRAIN_CERT_FORMAT_VERSION {
            return Err(CancellationDrainCertificateError::UnsupportedVersion(
                version,
            ));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(CancellationDrainCertificateError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(CancellationDrainCertificateError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(CancellationDrainCertificateError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(CancellationDrainCertificateError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let cert = Self::decode_canonical(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(CancellationDrainCertificateError::TrailingBytes);
        }
        cert.validate()?;
        Ok(cert)
    }

    /// Emits deterministic sorted-key compact JSON strictly conforming to
    /// `schemas/cancellation_drain_certificate.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, CancellationDrainCertificateError> {
        self.validate()?;
        let mut out = String::with_capacity(1024);
        out.push('{');
        push_key(&mut out, "abandonedChildren");
        write_str_slice(&mut out, &self.abandoned_children);
        out.push(',');
        push_kv_str(&mut out, "certificateDigest", &self.certificate_digest);
        out.push(',');
        push_key(&mut out, "completedChildren");
        write_str_slice(&mut out, &self.completed_children);
        out.push(',');
        push_key(&mut out, "lastAuthorityAnchor");
        match &self.last_authority_anchor {
            Some(anchor) => anchor.write_canonical_json(&mut out),
            None => out.push_str("null"),
        }
        out.push(',');
        push_key(&mut out, "outstandingEffects");
        write_str_slice(&mut out, &self.outstanding_effects);
        out.push(',');
        push_key(&mut out, "potentialSamples");
        out.push('[');
        for (idx, sample) in self.potential_samples.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_potential_sample_json(&mut out, sample);
        }
        out.push(']');
        out.push(',');
        push_key(&mut out, "reasonChain");
        write_str_slice(&mut out, &self.reason_chain);
        out.push(',');
        push_kv_str(&mut out, "regionId", &self.region_id);
        out.push(',');
        push_kv_str(&mut out, "requestId", &self.request_id);
        out.push(',');
        push_key(&mut out, "requestedAt");
        write_timestamp_json(&mut out, &self.requested_at);
        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);
        out.push(',');
        push_kv_str(&mut out, "terminalOutcome", self.terminal_outcome.as_str());
        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/cancellation_drain_certificate.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, CancellationDrainCertificateError> {
        let val = json_input::parse(text)
            .map_err(|e| CancellationDrainCertificateError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/cancellation_drain_certificate.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, CancellationDrainCertificateError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "regionId",
            "requestId",
            "requestedAt",
            "reasonChain",
            "potentialSamples",
            "completedChildren",
            "abandonedChildren",
            "outstandingEffects",
            "lastAuthorityAnchor",
            "terminalOutcome",
            "certificateDigest",
        ];
        let obj = value.object().ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(
                "cancellation_drain_certificate root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "cancellation_drain_certificate")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(CancellationDrainCertificateError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let region_id = req_str(obj, "regionId")?.to_owned();
        let request_id = req_str(obj, "requestId")?.to_owned();
        let requested_at = parse_timestamp_json(obj.get("requestedAt").ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload("missing requestedAt".to_owned())
        })?)?;
        let reason_chain = req_str_array(obj, "reasonChain", MAX_CANCEL_DRAIN_REASON_CHAIN)?;
        let samples_arr = req_array(obj, "potentialSamples")?;
        if samples_arr.len() > MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES {
            return Err(CancellationDrainCertificateError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut potential_samples = Vec::with_capacity(samples_arr.len());
        for (idx, item) in samples_arr.iter().enumerate() {
            potential_samples.push(parse_potential_sample_json(item, idx)?);
        }
        let completed_children =
            req_str_array(obj, "completedChildren", MAX_CANCEL_DRAIN_CHILDREN)?;
        let abandoned_children =
            req_str_array(obj, "abandonedChildren", MAX_CANCEL_DRAIN_CHILDREN)?;
        let outstanding_effects =
            req_str_array(obj, "outstandingEffects", MAX_CANCEL_DRAIN_CHILDREN)?;

        let anchor_val = obj.get("lastAuthorityAnchor").ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(
                "missing lastAuthorityAnchor".to_owned(),
            )
        })?;
        let last_authority_anchor = match anchor_val {
            Value::Null => None,
            other => Some(
                EvidenceAnchorRecordV1::from_json_value(other).map_err(|e| match e {
                    DecisionCardError::SchemaMismatch { expected, observed } => {
                        CancellationDrainCertificateError::SchemaMismatch { expected, observed }
                    }
                    other_err => CancellationDrainCertificateError::MalformedPayload(format!(
                        "lastAuthorityAnchor invalid: {other_err}"
                    )),
                })?,
            ),
        };

        let outcome_str = req_str(obj, "terminalOutcome")?;
        let terminal_outcome = CancelDrainOutcomeV1::parse(outcome_str).ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(format!(
                "invalid terminalOutcome '{outcome_str}'"
            ))
        })?;
        let certificate_digest = req_str(obj, "certificateDigest")?.to_owned();

        let cert = Self {
            region_id,
            request_id,
            requested_at,
            reason_chain,
            potential_samples,
            completed_children,
            abandoned_children,
            outstanding_effects,
            last_authority_anchor,
            terminal_outcome,
            certificate_digest,
        };
        cert.validate()?;
        Ok(cert)
    }
}

impl CanonicalEncode for CancellationDrainCertificateV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.encode_body_canonical(encoder);
        encoder.text(&self.certificate_digest);
    }
}

impl CanonicalDecode for CancellationDrainCertificateV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(ContractError::InvalidIdentifier);
        }
        let region_str = decoder.text()?;
        if region_str.trim().is_empty() || region_str.len() > MAX_CANCEL_DRAIN_SHORT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let region_id = region_str.to_owned();
        let req_str = decoder.text()?;
        if req_str.trim().is_empty() || req_str.len() > MAX_CANCEL_DRAIN_SHORT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let request_id = req_str.to_owned();
        let requested_at = CancelDrainTimestampV1::decode_canonical(decoder)?;

        let reason_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if reason_count == 0
            || reason_count > MAX_CANCEL_DRAIN_REASON_CHAIN
            || reason_count.saturating_mul(4) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut reason_chain = Vec::with_capacity(reason_count);
        for _ in 0..reason_count {
            let r = decoder.text()?;
            if r.trim().is_empty() || r.len() > MAX_CANCEL_DRAIN_LONG_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            reason_chain.push(r.to_owned());
        }

        let sample_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if sample_count > MAX_CANCEL_DRAIN_POTENTIAL_SAMPLES
            || sample_count.saturating_mul(20) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut potential_samples = Vec::with_capacity(sample_count);
        for _ in 0..sample_count {
            potential_samples.push(DrainPotentialSampleV1::decode_canonical(decoder)?);
        }

        let completed_children = decode_bounded_short_vec(decoder, MAX_CANCEL_DRAIN_CHILDREN)?;
        let abandoned_children = decode_bounded_short_vec(decoder, MAX_CANCEL_DRAIN_CHILDREN)?;
        let outstanding_effects = decode_bounded_short_vec(decoder, MAX_CANCEL_DRAIN_CHILDREN)?;

        let last_authority_anchor = if decoder.bool()? {
            Some(EvidenceAnchorRecordV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let terminal_outcome = CancelDrainOutcomeV1::decode_canonical(decoder)?;

        let digest_str = decoder.text()?;
        if !is_lower_token(digest_str) {
            return Err(ContractError::InvalidIdentifier);
        }
        let certificate_digest = digest_str.to_owned();

        let cert = Self {
            region_id,
            request_id,
            requested_at,
            reason_chain,
            potential_samples,
            completed_children,
            abandoned_children,
            outstanding_effects,
            last_authority_anchor,
            terminal_outcome,
            certificate_digest,
        };
        cert.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(cert)
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(CancellationDrainCertificateV1::SCHEMA.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn canonical_f64_bits(v: f64) -> u64 {
    if v == 0.0 {
        0.0_f64.to_bits()
    } else {
        v.to_bits()
    }
}

fn is_lower_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 8 || bytes.len() > MAX_CANCEL_DRAIN_SHORT_BYTES {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..].iter().all(|&b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b':' | b'+' | b'.' | b'_' | b'-')
    })
}

fn has_forbidden_char(text: &str) -> bool {
    text.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
            )
    })
}

fn check_nonempty_str(
    val: &str,
    max_len: usize,
    field: &str,
) -> Result<(), CancellationDrainCertificateError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(CancellationDrainCertificateError::MalformedPayload(
            format!("{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"),
        ));
    }
    Ok(())
}

fn validate_unique_short_ids<'a>(
    items: &'a [String],
    field: &str,
    limit: usize,
) -> Result<BTreeSet<&'a str>, CancellationDrainCertificateError> {
    if items.len() > limit {
        return Err(CancellationDrainCertificateError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut seen = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        check_nonempty_str(
            item,
            MAX_CANCEL_DRAIN_SHORT_BYTES,
            &format!("{field}[{idx}]"),
        )?;
        if !seen.insert(item.as_str()) {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!("duplicate entry '{item}' in {field}"),
            ));
        }
    }
    Ok(seen)
}

fn decode_bounded_short_vec(
    decoder: &mut CanonicalDecoder<'_>,
    limit: usize,
) -> Result<Vec<String>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
    if count > limit || count.saturating_mul(4) > decoder.remaining() {
        return Err(ContractError::CountBoundExceeded);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let s = decoder.text()?;
        if s.trim().is_empty() || s.len() > MAX_CANCEL_DRAIN_SHORT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn write_timestamp_json(out: &mut String, ts: &CancelDrainTimestampV1) {
    out.push('{');
    push_kv_str(out, "clockBasis", &ts.clock_basis);
    out.push(',');
    push_key(out, "earliestNs");
    let _ = write!(out, "{}", ts.earliest_ns);
    out.push(',');
    push_key(out, "latestNs");
    let _ = write!(out, "{}", ts.latest_ns);
    if let Some(reason) = &ts.uncertainty_reason {
        out.push(',');
        push_kv_str(out, "uncertaintyReason", reason);
    }
    out.push('}');
}

fn write_potential_sample_json(out: &mut String, sample: &DrainPotentialSampleV1) {
    out.push('{');
    push_kv_str(out, "regime", &sample.regime);
    out.push(',');
    push_key(out, "timeNs");
    let _ = write!(out, "{}", sample.time_ns);
    out.push(',');
    push_key(out, "value");
    let norm = if sample.value == 0.0 {
        0.0
    } else {
        sample.value
    };
    let rendered = norm.to_string();
    out.push_str(&rendered);
    if !rendered.contains(['.', 'e', 'E']) {
        out.push_str(".0");
    }
    out.push('}');
}

fn parse_timestamp_json(
    val: &Value,
) -> Result<CancelDrainTimestampV1, CancellationDrainCertificateError> {
    const ALLOWED: &[&str] = &["earliestNs", "latestNs", "clockBasis", "uncertaintyReason"];
    let obj = val.object().ok_or_else(|| {
        CancellationDrainCertificateError::MalformedPayload(
            "requestedAt must be JSON object".to_owned(),
        )
    })?;
    reject_unknown_keys(obj, ALLOWED, "requestedAt")?;
    let earliest_ns = req_i64(obj, "earliestNs", "requestedAt")?;
    let latest_ns = req_i64(obj, "latestNs", "requestedAt")?;
    let clock_basis = req_str(obj, "clockBasis")?.to_owned();
    let uncertainty_reason = match obj.get("uncertaintyReason") {
        None => None,
        Some(Value::Text(s)) => Some(s.clone()),
        Some(_) => {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                "requestedAt.uncertaintyReason must be string".to_owned(),
            ));
        }
    };
    let ts = CancelDrainTimestampV1 {
        earliest_ns,
        latest_ns,
        clock_basis,
        uncertainty_reason,
    };
    ts.validate()?;
    Ok(ts)
}

fn parse_potential_sample_json(
    val: &Value,
    idx: usize,
) -> Result<DrainPotentialSampleV1, CancellationDrainCertificateError> {
    const ALLOWED: &[&str] = &["timeNs", "value", "regime"];
    let ctx = format!("potentialSamples[{idx}]");
    let obj = val.object().ok_or_else(|| {
        CancellationDrainCertificateError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let time_ns = req_i64(obj, "timeNs", &ctx)?;
    let raw_val = obj.get("value").ok_or_else(|| {
        CancellationDrainCertificateError::MalformedPayload(format!("missing {ctx}.value"))
    })?;
    let value = match raw_val {
        Value::Number(raw) => {
            let f = raw.parse::<f64>().map_err(|_| {
                CancellationDrainCertificateError::MalformedPayload(format!(
                    "{ctx}.value invalid number"
                ))
            })?;
            if !f.is_finite() || f < 0.0 {
                return Err(CancellationDrainCertificateError::MalformedPayload(
                    format!("{ctx}.value must be finite and >= 0"),
                ));
            }
            if f == 0.0 { 0.0 } else { f }
        }
        _ => {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!("{ctx}.value must be number"),
            ));
        }
    };
    let regime = req_str(obj, "regime")?.to_owned();
    let sample = DrainPotentialSampleV1 {
        time_ns,
        value,
        regime,
    };
    sample.validate(idx)?;
    Ok(sample)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), CancellationDrainCertificateError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(CancellationDrainCertificateError::MalformedPayload(
                format!("unknown property '{k}' in {context} (additionalProperties: false)"),
            ));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, CancellationDrainCertificateError> {
    obj.get(key)
        .ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(format!("missing {key}"))
        })?
        .text()
        .ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(format!("{key} must be string"))
        })
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a [Value], CancellationDrainCertificateError> {
    obj.get(key)
        .ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(format!("missing {key}"))
        })?
        .array()
        .ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(format!("{key} must be array"))
        })
}

fn req_str_array(
    obj: &BTreeMap<String, Value>,
    key: &str,
    limit: usize,
) -> Result<Vec<String>, CancellationDrainCertificateError> {
    let arr = req_array(obj, key)?;
    if arr.len() > limit {
        return Err(CancellationDrainCertificateError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            CancellationDrainCertificateError::MalformedPayload(format!(
                "{key}[{idx}] must be string"
            ))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn req_i64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<i64, CancellationDrainCertificateError> {
    let val = obj.get(key).ok_or_else(|| {
        CancellationDrainCertificateError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    match val {
        Value::Number(raw) => raw.parse::<i64>().map_err(|_| {
            CancellationDrainCertificateError::MalformedPayload(format!(
                "{ctx}.{key} must be integer"
            ))
        }),
        _ => Err(CancellationDrainCertificateError::MalformedPayload(
            format!("{ctx}.{key} must be integer"),
        )),
    }
}

fn push_escaped_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_key(out: &mut String, key: &str) {
    push_escaped_str(out, key);
    out.push(':');
}

fn push_kv_str(out: &mut String, key: &str, val: &str) {
    push_key(out, key);
    push_escaped_str(out, val);
}

fn write_str_slice(out: &mut String, items: &[String]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, item);
    }
    out.push(']');
}
