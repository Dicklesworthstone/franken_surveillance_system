#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical contract, versioned checksummed binary wire
//! envelope (`FSSMER01`), strict sorted-key JSON codec, and immutability/compatibility verifier
//! for `SCHEMA-MODEL-RECEIPT-001` (`fss.model_execution_receipt.v1`).
//!
//! Semantic plane: `"cognition"` (derived/model evidence). A model execution receipt is derived
//! evidence only and NEVER grants effect authority (`grants_effect_authority() == false`).
//!
//! Compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-MODEL-RECEIPT-001`):
//! "input/model/plan/backend/numeric/budget/outcome and output identities preserved".

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};

/// Magic 8-byte header for canonical `ModelExecutionReceiptV1` binary wire envelopes.
pub const MODEL_EXECUTION_RECEIPT_WIRE_MAGIC: [u8; 8] = *b"FSSMER01";
/// Current format version for `ModelExecutionReceiptV1` binary wire envelopes.
pub const MODEL_EXECUTION_RECEIPT_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `ModelExecutionReceiptV1` binary wire bytes (512 KiB).
pub const MAX_MODEL_RECEIPT_WIRE_BYTES: usize = 512 * 1024;
/// Maximum byte length of `jobId` (`schemas/model_execution_receipt.v1.json`).
pub const MAX_MODEL_RECEIPT_JOB_ID_BYTES: usize = 256;
/// Maximum `inputRoots` count (`schemas/model_execution_receipt.v1.json`).
pub const MAX_MODEL_RECEIPT_INPUT_ROOTS: usize = 4096;
/// Maximum byte length of `backend.id`, `backend.featureSet[*]`, `batch.class`, and `errorId`.
pub const MAX_MODEL_RECEIPT_SHORT_STR_BYTES: usize = 128;
/// Maximum `backend.featureSet` items (`schemas/model_execution_receipt.v1.json`).
pub const MAX_MODEL_RECEIPT_FEATURES: usize = 128;
/// Maximum byte length of `backend.implementation` and `shadowComparison.divergenceClass`.
pub const MAX_MODEL_RECEIPT_MEDIUM_STR_BYTES: usize = 256;
/// Maximum byte length of `backend.hardware`, `cancelReason`, and `shadowComparison.oracleIdentity`.
pub const MAX_MODEL_RECEIPT_LONG_STR_BYTES: usize = 512;
/// Maximum number of metric entries in `shadowComparison.metrics`.
pub const MAX_MODEL_RECEIPT_SHADOW_METRICS: usize = 256;

const SENTINEL_PREFIX: &str = "fss-na:";

/// Typed error returned by `ModelExecutionReceiptV1` validation, wire/JSON codecs, and
/// preserved-identity compatibility verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelExecutionReceiptError {
    /// Binary wire header magic did not match `FSSMER01`.
    BadMagic([u8; 8]),
    /// Binary wire format version is unsupported.
    UnsupportedVersion(u32),
    /// Wire envelope was truncated before header, payload, or trailing checksum.
    Truncated,
    /// Trailing unconsumed bytes followed the declared payload.
    TrailingBytes,
    /// Wire envelope exceeded `MAX_MODEL_RECEIPT_WIRE_BYTES`.
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Trailing domain-separated SHA-256 checksum verification failed.
    ChecksumMismatch,
    /// JSON `schema` field did not equal `fss.model_execution_receipt.v1`.
    SchemaMismatch {
        /// Expected canonical schema identity.
        expected: &'static str,
        /// Observed schema string.
        observed: String,
    },
    /// Digest string was neither a valid `ContentDigest` (`sha256:`/`blake3:`) nor a valid
    /// `fss-na:<64 lower-hex>` non-applicable sentinel.
    InvalidDigest(String),
    /// Outcome state and `outputRoot`/`errorId`/`cancelReason` fields contradict each other.
    InconsistentOutcome(String),
    /// Structural JSON/field bound or syntax violation.
    MalformedPayload(String),
    /// Preserved-identity compatibility violation (`SCHEMA-MODEL-RECEIPT-001`).
    CompatibilityViolation(String),
    /// Underlying canonical/contract codec error.
    Contract(ContractError),
}

impl ModelExecutionReceiptError {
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
            Self::ChecksumMismatch => "ERR-NEG-CHECKSUM-MISMATCH-001",
            Self::CompatibilityViolation(_) => "ERR-MODEL-GENERATION-001",
            Self::InvalidDigest(_)
            | Self::InconsistentOutcome(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => "ERR-MODEL-OUTPUT-001",
        }
    }

    /// Typed recovery classification for callers handling receipt failures.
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
            | Self::InvalidDigest(_)
            | Self::InconsistentOutcome(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for ModelExecutionReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(magic) => write!(f, "invalid model receipt wire magic: {magic:?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported model receipt wire format version: {v}")
            }
            Self::Truncated => write!(f, "truncated model execution receipt wire envelope"),
            Self::TrailingBytes => write!(f, "trailing bytes in model execution receipt envelope"),
            Self::Oversized { limit, actual } => {
                write!(f, "model receipt wire envelope {actual} exceeds {limit}")
            }
            Self::ChecksumMismatch => {
                write!(f, "model execution receipt wire checksum mismatch")
            }
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "model execution receipt schema mismatch: expected {expected}, observed {observed}"
            ),
            Self::InvalidDigest(raw) => write!(f, "invalid model receipt digest: '{raw}'"),
            Self::InconsistentOutcome(msg) => write!(f, "inconsistent receipt outcome: {msg}"),
            Self::MalformedPayload(msg) => write!(f, "malformed model execution receipt: {msg}"),
            Self::CompatibilityViolation(msg) => {
                write!(f, "model execution receipt compatibility violation: {msg}")
            }
            Self::Contract(err) => write!(f, "contract error: {err}"),
        }
    }
}

impl Error for ModelExecutionReceiptError {}

impl From<ContractError> for ModelExecutionReceiptError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Digest carried in `fss.model_execution_receipt.v1`: either an authentic content-addressed
/// [`ContentDigest`] (`sha256:` / `blake3:`) or a typed `fss-na:<64 lower-hex>` sentinel marking
/// a non-applicable required field for reference-only (unactivated) runs.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModelReceiptDigest {
    /// Authentic content digest (`sha256:` or `blake3:`).
    Content(ContentDigest),
    /// Typed non-applicable sentinel (`fss-na:<64 lower-hex>`). Satisfies the JSON Schema digest
    /// grammar while failing `ContentDigest::parse`, preventing activation-backed confusion.
    NotApplicableSentinel(String),
}

impl ModelReceiptDigest {
    /// Wraps an authentic [`ContentDigest`].
    #[must_use]
    pub const fn content(digest: ContentDigest) -> Self {
        Self::Content(digest)
    }

    /// Constructs a deterministic domain-separated `fss-na:<64 lower-hex>` sentinel for a
    /// non-applicable field on a reference-only execution.
    #[must_use]
    pub fn not_applicable_sentinel(field: &str, reason: &str) -> Self {
        let seed = format!("fss.model_execution_receipt.v1/sentinel/{field}/{reason}");
        let digest = ContentDigest::sha256(seed.as_bytes());
        let mut hex = String::with_capacity(64);
        for b in digest.bytes() {
            let _ = write!(&mut hex, "{b:02x}");
        }
        Self::NotApplicableSentinel(hex)
    }

    /// Parses either a canonical `ContentDigest` (`sha256:`/`blake3:`) or `fss-na:<64 lower-hex>`.
    pub fn parse(text: &str) -> Result<Self, ModelExecutionReceiptError> {
        if let Some(hex) = text.strip_prefix(SENTINEL_PREFIX) {
            if is_lower_hex_64(hex) {
                return Ok(Self::NotApplicableSentinel(hex.to_owned()));
            }
            return Err(ModelExecutionReceiptError::InvalidDigest(text.to_owned()));
        }
        ContentDigest::parse(text)
            .map(Self::Content)
            .map_err(|_| ModelExecutionReceiptError::InvalidDigest(text.to_owned()))
    }

    /// Renders the canonical schema-compliant digest string.
    #[must_use]
    pub fn to_text(&self) -> String {
        match self {
            Self::Content(digest) => digest.to_text(),
            Self::NotApplicableSentinel(hex) => format!("{SENTINEL_PREFIX}{hex}"),
        }
    }

    /// Returns `true` when this digest is a non-applicable reference-only sentinel.
    #[must_use]
    pub const fn is_not_applicable(&self) -> bool {
        matches!(self, Self::NotApplicableSentinel(_))
    }

    /// Returns the inner authentic [`ContentDigest`], or `None` for a sentinel.
    #[must_use]
    pub const fn as_content(&self) -> Option<ContentDigest> {
        match self {
            Self::Content(d) => Some(*d),
            Self::NotApplicableSentinel(_) => None,
        }
    }

    /// Validates sentinel hex syntax (authentic `ContentDigest` is valid by construction).
    pub fn validate(&self) -> Result<(), ModelExecutionReceiptError> {
        match self {
            Self::Content(_) => Ok(()),
            Self::NotApplicableSentinel(hex) => {
                if is_lower_hex_64(hex) {
                    Ok(())
                } else {
                    Err(ModelExecutionReceiptError::InvalidDigest(format!(
                        "{SENTINEL_PREFIX}{hex}"
                    )))
                }
            }
        }
    }
}

impl CanonicalEncode for ModelReceiptDigest {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Content(digest) => {
                encoder.u8(1);
                digest.encode_canonical(encoder);
            }
            Self::NotApplicableSentinel(hex) => {
                encoder.u8(2);
                encoder.text(hex);
            }
        }
    }
}

impl CanonicalDecode for ModelReceiptDigest {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::Content(ContentDigest::decode_canonical(decoder)?)),
            2 => {
                let hex = decoder.text()?;
                if !is_lower_hex_64(hex) {
                    return Err(ContractError::InvalidDigest);
                }
                Ok(Self::NotApplicableSentinel(hex.to_owned()))
            }
            tag => Err(ContractError::UnknownEntryTag(tag)),
        }
    }
}

/// Complete seven-state execution outcome enum from `schemas/model_execution_receipt.v1.json`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModelExecutionOutcomeV1 {
    /// Execution succeeded and produced a verified `outputRoot`.
    Ok,
    /// Execution failed with a stable `errorId`.
    Error,
    /// Cooperative cancellation completed with `cancelReason`.
    Cancelled,
    /// Execution panicked and was contained; never yields a valid output.
    Panicked,
    /// Execution ran out of memory; never yields a valid output.
    Oom,
    /// Execution hit resource budget limits; never yields a valid output.
    BudgetExhausted,
    /// Outcome could not be conclusively established; never yields a valid output.
    Indeterminate,
}

impl ModelExecutionOutcomeV1 {
    /// Stable schema token spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Panicked => "panicked",
            Self::Oom => "oom",
            Self::BudgetExhausted => "budget_exhausted",
            Self::Indeterminate => "indeterminate",
        }
    }

    /// Parses an outcome from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "ok" => Some(Self::Ok),
            "error" => Some(Self::Error),
            "cancelled" => Some(Self::Cancelled),
            "panicked" => Some(Self::Panicked),
            "oom" => Some(Self::Oom),
            "budget_exhausted" => Some(Self::BudgetExhausted),
            "indeterminate" => Some(Self::Indeterminate),
            _ => None,
        }
    }
}

impl CanonicalEncode for ModelExecutionOutcomeV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for ModelExecutionOutcomeV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Execution backend descriptor (`schemas/model_execution_receipt.v1.json#/properties/backend`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelBackendDescriptorV1 {
    /// Backend identifier (`1..=128`).
    pub id: String,
    /// Implementation identity (`1..=256`).
    pub implementation: String,
    /// Hardware profile (`1..=512`).
    pub hardware: String,
    /// Ordered feature and sentinel tags (`0..=128`, each `<= 128`).
    pub feature_set: Vec<String>,
}

impl ModelBackendDescriptorV1 {
    /// Validates all backend descriptor string and count bounds.
    pub fn validate(&self) -> Result<(), ModelExecutionReceiptError> {
        check_nonempty_str(&self.id, MAX_MODEL_RECEIPT_SHORT_STR_BYTES, "backend.id")?;
        check_nonempty_str(
            &self.implementation,
            MAX_MODEL_RECEIPT_MEDIUM_STR_BYTES,
            "backend.implementation",
        )?;
        check_nonempty_str(
            &self.hardware,
            MAX_MODEL_RECEIPT_LONG_STR_BYTES,
            "backend.hardware",
        )?;
        if self.feature_set.len() > MAX_MODEL_RECEIPT_FEATURES {
            return Err(ModelExecutionReceiptError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (idx, feat) in self.feature_set.iter().enumerate() {
            if feat.len() > MAX_MODEL_RECEIPT_SHORT_STR_BYTES || has_forbidden_char(feat) {
                return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                    "backend.featureSet[{idx}] violates length (<= {MAX_MODEL_RECEIPT_SHORT_STR_BYTES}) or character bounds"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelBackendDescriptorV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.id);
        encoder.text(&self.implementation);
        encoder.text(&self.hardware);
        encoder.u64(self.feature_set.len() as u64);
        for feat in &self.feature_set {
            encoder.text(feat);
        }
    }
}

impl CanonicalDecode for ModelBackendDescriptorV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let id = decoder.text()?.to_owned();
        let implementation = decoder.text()?.to_owned();
        let hardware = decoder.text()?.to_owned();
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count > MAX_MODEL_RECEIPT_FEATURES || count.saturating_mul(4) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut feature_set = Vec::with_capacity(count);
        for _ in 0..count {
            feature_set.push(decoder.text()?.to_owned());
        }
        let desc = Self {
            id,
            implementation,
            hardware,
            feature_set,
        };
        desc.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(desc)
    }
}

/// Optional batch descriptor (`schemas/model_execution_receipt.v1.json#/properties/batch`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelBatchDescriptorV1 {
    /// Batch scheduling class (`<= 128`).
    pub class: Option<String>,
    /// Batch element count (`>= 1`).
    pub size: Option<u64>,
    /// Canonical batch shape digest.
    pub shape_digest: Option<ModelReceiptDigest>,
}

impl ModelBatchDescriptorV1 {
    /// Validates optional batch descriptor fields.
    pub fn validate(&self) -> Result<(), ModelExecutionReceiptError> {
        if let Some(cls) = &self.class
            && (cls.len() > MAX_MODEL_RECEIPT_SHORT_STR_BYTES || has_forbidden_char(cls))
        {
            return Err(ModelExecutionReceiptError::MalformedPayload(
                "batch.class violates length or character bounds".to_owned(),
            ));
        }
        if let Some(sz) = self.size
            && sz == 0
        {
            return Err(ModelExecutionReceiptError::MalformedPayload(
                "batch.size must be >= 1".to_owned(),
            ));
        }
        if let Some(d) = &self.shape_digest {
            d.validate()?;
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelBatchDescriptorV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match &self.class {
            Some(c) => {
                encoder.bool(true);
                encoder.text(c);
            }
            None => encoder.bool(false),
        }
        match self.size {
            Some(s) => {
                encoder.bool(true);
                encoder.u64(s);
            }
            None => encoder.bool(false),
        }
        match &self.shape_digest {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ModelBatchDescriptorV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let class = if decoder.bool()? {
            Some(decoder.text()?.to_owned())
        } else {
            None
        };
        let size = if decoder.bool()? {
            Some(decoder.u64()?)
        } else {
            None
        };
        let shape_digest = if decoder.bool()? {
            Some(ModelReceiptDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        let batch = Self {
            class,
            size,
            shape_digest,
        };
        batch
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(batch)
    }
}

/// Resource budget or actual usage counters (`budget` and `usage` objects in
/// `schemas/model_execution_receipt.v1.json`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelResourceCountersV1 {
    /// Input tensor bytes.
    pub input_bytes: u64,
    /// Output tensor bytes.
    pub output_bytes: u64,
    /// Peak working-set bytes.
    pub peak_bytes: u64,
    /// Deterministic computational work units (e.g. MACs / FLOPs).
    pub work_units: u64,
    /// Wall-clock duration in nanoseconds.
    pub wall_ns: u64,
}

impl CanonicalEncode for ModelResourceCountersV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.input_bytes);
        encoder.u64(self.output_bytes);
        encoder.u64(self.peak_bytes);
        encoder.u64(self.work_units);
        encoder.u64(self.wall_ns);
    }
}

impl CanonicalDecode for ModelResourceCountersV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            input_bytes: decoder.u64()?,
            output_bytes: decoder.u64()?,
            peak_bytes: decoder.u64()?,
            work_units: decoder.u64()?,
            wall_ns: decoder.u64()?,
        })
    }
}

/// Optional laboratory/shadow oracle comparison block
/// (`schemas/model_execution_receipt.v1.json#/properties/shadowComparison`).
#[derive(Clone, Debug)]
pub struct ModelShadowComparisonV1 {
    /// Oracle identity (`<= 512`).
    pub oracle_identity: Option<String>,
    /// Oracle output digest.
    pub oracle_output_digest: Option<ModelReceiptDigest>,
    /// Divergence classification (`<= 256`).
    pub divergence_class: Option<String>,
    /// Finite scalar comparison metrics (`<= 256` entries).
    pub metrics: Option<BTreeMap<String, f64>>,
}

impl PartialEq for ModelShadowComparisonV1 {
    fn eq(&self, other: &Self) -> bool {
        self.oracle_identity == other.oracle_identity
            && self.oracle_output_digest == other.oracle_output_digest
            && self.divergence_class == other.divergence_class
            && match (&self.metrics, &other.metrics) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.len() == b.len()
                        && a.iter().zip(b.iter()).all(|((ka, va), (kb, vb))| {
                            ka == kb && canonical_f64_bits(*va) == canonical_f64_bits(*vb)
                        })
                }
                _ => false,
            }
    }
}

impl Eq for ModelShadowComparisonV1 {}

impl ModelShadowComparisonV1 {
    /// Validates string lengths, digest syntax, and metric finiteness/bounds.
    pub fn validate(&self) -> Result<(), ModelExecutionReceiptError> {
        if let Some(id) = &self.oracle_identity
            && (id.len() > MAX_MODEL_RECEIPT_LONG_STR_BYTES || has_forbidden_char(id))
        {
            return Err(ModelExecutionReceiptError::MalformedPayload(
                "shadowComparison.oracleIdentity violates length or character bounds".to_owned(),
            ));
        }
        if let Some(d) = &self.oracle_output_digest {
            d.validate()?;
        }
        if let Some(dc) = &self.divergence_class
            && (dc.len() > MAX_MODEL_RECEIPT_MEDIUM_STR_BYTES || has_forbidden_char(dc))
        {
            return Err(ModelExecutionReceiptError::MalformedPayload(
                "shadowComparison.divergenceClass violates length or character bounds".to_owned(),
            ));
        }
        if let Some(metrics) = &self.metrics {
            if metrics.len() > MAX_MODEL_RECEIPT_SHADOW_METRICS {
                return Err(ModelExecutionReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            for (k, v) in metrics {
                if k.is_empty()
                    || k.len() > MAX_MODEL_RECEIPT_SHORT_STR_BYTES
                    || has_forbidden_char(k)
                {
                    return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                        "shadowComparison.metrics key '{k}' violates length or character bounds"
                    )));
                }
                if !v.is_finite() {
                    return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                        "shadowComparison.metrics['{k}'] must be finite"
                    )));
                }
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelShadowComparisonV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match &self.oracle_identity {
            Some(id) => {
                encoder.bool(true);
                encoder.text(id);
            }
            None => encoder.bool(false),
        }
        match &self.oracle_output_digest {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        match &self.divergence_class {
            Some(dc) => {
                encoder.bool(true);
                encoder.text(dc);
            }
            None => encoder.bool(false),
        }
        match &self.metrics {
            Some(map) => {
                encoder.bool(true);
                encoder.u64(map.len() as u64);
                for (k, v) in map {
                    encoder.text(k);
                    encoder.u64(canonical_f64_bits(*v));
                }
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ModelShadowComparisonV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let oracle_identity = if decoder.bool()? {
            Some(decoder.text()?.to_owned())
        } else {
            None
        };
        let oracle_output_digest = if decoder.bool()? {
            Some(ModelReceiptDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        let divergence_class = if decoder.bool()? {
            Some(decoder.text()?.to_owned())
        } else {
            None
        };
        let metrics = if decoder.bool()? {
            let count =
                usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
            if count > MAX_MODEL_RECEIPT_SHADOW_METRICS
                || count.saturating_mul(12) > decoder.remaining()
            {
                return Err(ContractError::CountBoundExceeded);
            }
            let mut map = BTreeMap::new();
            let mut prev_key: Option<String> = None;
            for _ in 0..count {
                let k = decoder.text()?.to_owned();
                if prev_key.as_deref().is_some_and(|p| p >= k.as_str()) {
                    return Err(ContractError::NonCanonicalOrdering);
                }
                let bits = decoder.u64()?;
                let val = f64::from_bits(bits);
                if !val.is_finite() {
                    return Err(ContractError::InvalidIdentifier);
                }
                // Reject non-canonical -0.0 bit pattern in binary decode.
                if val == 0.0 && bits != 0.0_f64.to_bits() {
                    return Err(ContractError::NonCanonicalOrdering);
                }
                prev_key = Some(k.clone());
                map.insert(k, val);
            }
            Some(map)
        } else {
            None
        };
        let sc = Self {
            oracle_identity,
            oracle_output_digest,
            divergence_class,
            metrics,
        };
        sc.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(sc)
    }
}

/// Canonical machine contract owning `SCHEMA-MODEL-RECEIPT-001` (`fss.model_execution_receipt.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelExecutionReceiptV1 {
    /// Deterministic job identity (`1..=256`).
    pub job_id: String,
    /// Input tensor and upstream source decode-receipt roots (`1..=4096`).
    pub input_roots: Vec<ModelReceiptDigest>,
    /// Verified immutable model package root (or `fss-na:` sentinel for reference-only runs).
    pub model_package_root: ModelReceiptDigest,
    /// Model activation generation digest (or `fss-na:` sentinel for unactivated runs).
    pub activation_generation: ModelReceiptDigest,
    /// Preprocessing program descriptor digest.
    pub preprocess_program: ModelReceiptDigest,
    /// Postprocessing program descriptor digest.
    pub postprocess_program: ModelReceiptDigest,
    /// Frozen operator registry generation digest.
    pub operator_registry_generation: ModelReceiptDigest,
    /// Execution plan digest.
    pub execution_plan_digest: ModelReceiptDigest,
    /// Execution backend identity and feature set.
    pub backend: ModelBackendDescriptorV1,
    /// Optional batch scheduling metadata.
    pub batch: Option<ModelBatchDescriptorV1>,
    /// Numeric policy descriptor digest.
    pub numeric_policy_digest: ModelReceiptDigest,
    /// Configured resource execution budget.
    pub budget: ModelResourceCountersV1,
    /// Actual measured resource usage.
    pub usage: ModelResourceCountersV1,
    /// Seven-valued execution outcome.
    pub outcome: ModelExecutionOutcomeV1,
    /// Cancellation stage/reason when `outcome == Cancelled`.
    pub cancel_reason: Option<String>,
    /// Stable error ID when `outcome == Error` (or diagnostic error on failure outcomes).
    pub error_id: Option<String>,
    /// Verified output tensor root digest (present iff `outcome == Ok`).
    pub output_root: Option<ModelReceiptDigest>,
    /// Optional operator trace hash-chain digest.
    pub operator_trace_digest: Option<ModelReceiptDigest>,
    /// Execution decision-path digest.
    pub decision_path_digest: ModelReceiptDigest,
    /// Optional laboratory/shadow oracle comparison.
    pub shadow_comparison: Option<ModelShadowComparisonV1>,
}

impl ModelExecutionReceiptV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-MODEL-RECEIPT-001`).
    pub const SCHEMA: &'static str = "fss.model_execution_receipt.v1";
    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-MODEL-EXECUTION-RECEIPT-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.model_execution_receipt.receipt.v1";

    /// A model execution receipt is derived/model evidence and NEVER grants effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Returns `true` if any bound digest carries a `fss-na:` non-applicable sentinel, marking
    /// this receipt as reference-only (not activation-backed evidence).
    #[must_use]
    pub fn is_reference_only(&self) -> bool {
        self.model_package_root.is_not_applicable()
            || self.activation_generation.is_not_applicable()
            || self
                .input_roots
                .iter()
                .any(ModelReceiptDigest::is_not_applicable)
            || self.preprocess_program.is_not_applicable()
            || self.postprocess_program.is_not_applicable()
            || self.operator_registry_generation.is_not_applicable()
            || self.execution_plan_digest.is_not_applicable()
            || self.numeric_policy_digest.is_not_applicable()
            || self.decision_path_digest.is_not_applicable()
            || self
                .output_root
                .as_ref()
                .is_some_and(ModelReceiptDigest::is_not_applicable)
            || self
                .operator_trace_digest
                .as_ref()
                .is_some_and(ModelReceiptDigest::is_not_applicable)
            || self
                .batch
                .as_ref()
                .and_then(|b| b.shape_digest.as_ref())
                .is_some_and(ModelReceiptDigest::is_not_applicable)
            || self
                .shadow_comparison
                .as_ref()
                .and_then(|s| s.oracle_output_digest.as_ref())
                .is_some_and(ModelReceiptDigest::is_not_applicable)
    }

    /// Validates all schema bounds, digest syntax, and outcome/output consistency invariants.
    pub fn validate(&self) -> Result<(), ModelExecutionReceiptError> {
        check_nonempty_str(&self.job_id, MAX_MODEL_RECEIPT_JOB_ID_BYTES, "jobId")?;
        if self.input_roots.is_empty() || self.input_roots.len() > MAX_MODEL_RECEIPT_INPUT_ROOTS {
            return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                "inputRoots count must be within 1..={MAX_MODEL_RECEIPT_INPUT_ROOTS}"
            )));
        }
        for root in &self.input_roots {
            root.validate()?;
        }
        self.model_package_root.validate()?;
        self.activation_generation.validate()?;
        self.preprocess_program.validate()?;
        self.postprocess_program.validate()?;
        self.operator_registry_generation.validate()?;
        self.execution_plan_digest.validate()?;
        self.backend.validate()?;
        if let Some(batch) = &self.batch {
            batch.validate()?;
        }
        self.numeric_policy_digest.validate()?;
        if let Some(reason) = &self.cancel_reason
            && (reason.is_empty()
                || reason.len() > MAX_MODEL_RECEIPT_LONG_STR_BYTES
                || has_forbidden_char(reason))
        {
            return Err(ModelExecutionReceiptError::MalformedPayload(
                "cancelReason violates length (1..=512) or character bounds".to_owned(),
            ));
        }
        if let Some(err_id) = &self.error_id
            && (err_id.is_empty()
                || err_id.len() > MAX_MODEL_RECEIPT_SHORT_STR_BYTES
                || has_forbidden_char(err_id))
        {
            return Err(ModelExecutionReceiptError::MalformedPayload(
                "errorId violates length (1..=128) or character bounds".to_owned(),
            ));
        }
        if let Some(out) = &self.output_root {
            out.validate()?;
        }
        if let Some(trace) = &self.operator_trace_digest {
            trace.validate()?;
        }
        self.decision_path_digest.validate()?;
        if let Some(sc) = &self.shadow_comparison {
            sc.validate()?;
        }

        // Strict seven-state outcome consistency invariants:
        match self.outcome {
            ModelExecutionOutcomeV1::Ok => {
                match &self.output_root {
                    None => {
                        return Err(ModelExecutionReceiptError::InconsistentOutcome(
                            "outputRoot must be present when outcome is ok".to_owned(),
                        ));
                    }
                    Some(ModelReceiptDigest::NotApplicableSentinel(_)) => {
                        return Err(ModelExecutionReceiptError::InconsistentOutcome(
                            "outputRoot must be an authentic content digest (not fss-na: sentinel) when outcome is ok"
                                .to_owned(),
                        ));
                    }
                    Some(ModelReceiptDigest::Content(_)) => {}
                }
                if self.error_id.is_some() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(
                        "errorId must be null when outcome is ok".to_owned(),
                    ));
                }
                if self.cancel_reason.is_some() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(
                        "cancelReason must be null when outcome is ok".to_owned(),
                    ));
                }
            }
            ModelExecutionOutcomeV1::Error => {
                if self.error_id.is_none() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(
                        "errorId must be present when outcome is error".to_owned(),
                    ));
                }
                if self.output_root.is_some() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(
                        "outputRoot must be null when outcome is error".to_owned(),
                    ));
                }
            }
            ModelExecutionOutcomeV1::Cancelled => {
                if self.cancel_reason.is_none() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(
                        "cancelReason must be present when outcome is cancelled".to_owned(),
                    ));
                }
                if self.output_root.is_some() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(
                        "outputRoot must be null when outcome is cancelled".to_owned(),
                    ));
                }
            }
            ModelExecutionOutcomeV1::Panicked
            | ModelExecutionOutcomeV1::Oom
            | ModelExecutionOutcomeV1::BudgetExhausted
            | ModelExecutionOutcomeV1::Indeterminate => {
                if self.output_root.is_some() {
                    return Err(ModelExecutionReceiptError::InconsistentOutcome(format!(
                        "outputRoot must be null when outcome is {}",
                        self.outcome.as_str()
                    )));
                }
            }
        }
        Ok(())
    }

    /// Computes the deterministic canonical digest under `SCHEMA-DOMAIN-MODEL-EXECUTION-RECEIPT-001`
    /// (`fss.model_execution_receipt.receipt.v1`), validating all invariants first.
    pub fn receipt_digest(&self) -> Result<ContentDigest, ModelExecutionReceiptError> {
        self.validate()?;
        Ok(self.canonical_digest(Self::DIGEST_DOMAIN))
    }

    /// Enforces `SCHEMA-MODEL-RECEIPT-001`'s immutable compatibility rule between a replayed or
    /// re-emitted receipt and a prior canonical receipt:
    /// "input/model/plan/backend/numeric/budget/outcome and output identities preserved".
    pub fn verify_preserved_identity(
        &self,
        prior: &Self,
    ) -> Result<(), ModelExecutionReceiptError> {
        self.validate()?;
        prior.validate()?;
        if self.job_id != prior.job_id {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "jobId drifted between receipts".to_owned(),
            ));
        }
        if self.input_roots != prior.input_roots {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "inputRoots identity drifted".to_owned(),
            ));
        }
        if self.model_package_root != prior.model_package_root
            || self.activation_generation != prior.activation_generation
            || self.preprocess_program != prior.preprocess_program
            || self.postprocess_program != prior.postprocess_program
            || self.operator_registry_generation != prior.operator_registry_generation
        {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "model package, activation, pre/postprocess, or operator registry identity drifted"
                    .to_owned(),
            ));
        }
        if self.execution_plan_digest != prior.execution_plan_digest {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "executionPlanDigest drifted".to_owned(),
            ));
        }
        if self.backend != prior.backend {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "backend descriptor drifted".to_owned(),
            ));
        }
        if self.batch != prior.batch {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "batch descriptor drifted".to_owned(),
            ));
        }
        if self.numeric_policy_digest != prior.numeric_policy_digest {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "numericPolicyDigest drifted".to_owned(),
            ));
        }
        if self.budget != prior.budget {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "budget envelope drifted".to_owned(),
            ));
        }
        if self.outcome != prior.outcome
            || self.error_id != prior.error_id
            || self.cancel_reason != prior.cancel_reason
            || self.output_root != prior.output_root
            || self.operator_trace_digest != prior.operator_trace_digest
            || self.decision_path_digest != prior.decision_path_digest
        {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "outcome, errorId, cancelReason, outputRoot, operatorTraceDigest, or decisionPathDigest drifted"
                    .to_owned(),
            ));
        }
        if self.is_reference_only() != prior.is_reference_only() {
            return Err(ModelExecutionReceiptError::CompatibilityViolation(
                "reference-only sentinel status changed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Encodes this receipt into its versioned checksummed `FSSMER01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ModelExecutionReceiptError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_MODEL_RECEIPT_WIRE_BYTES {
            return Err(ModelExecutionReceiptError::Oversized {
                limit: MAX_MODEL_RECEIPT_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| ModelExecutionReceiptError::Oversized {
                limit: MAX_MODEL_RECEIPT_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&MODEL_EXECUTION_RECEIPT_WIRE_MAGIC);
        out.extend_from_slice(&MODEL_EXECUTION_RECEIPT_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies a `FSSMER01` binary wire envelope.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ModelExecutionReceiptError> {
        if bytes.len() > MAX_MODEL_RECEIPT_WIRE_BYTES {
            return Err(ModelExecutionReceiptError::Oversized {
                limit: MAX_MODEL_RECEIPT_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(ModelExecutionReceiptError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != MODEL_EXECUTION_RECEIPT_WIRE_MAGIC {
            return Err(ModelExecutionReceiptError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != MODEL_EXECUTION_RECEIPT_FORMAT_VERSION {
            return Err(ModelExecutionReceiptError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(ModelExecutionReceiptError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(ModelExecutionReceiptError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(ModelExecutionReceiptError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(ModelExecutionReceiptError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let receipt = Self::decode_canonical(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(ModelExecutionReceiptError::TrailingBytes);
        }
        receipt.validate()?;
        Ok(receipt)
    }

    /// Emits deterministic sorted-key compact JSON strictly conforming to
    /// `schemas/model_execution_receipt.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, ModelExecutionReceiptError> {
        self.validate()?;
        let mut out = String::with_capacity(1536);
        out.push('{');
        push_kv_str(
            &mut out,
            "activationGeneration",
            &self.activation_generation.to_text(),
        );
        out.push(',');
        push_key(&mut out, "backend");
        write_backend_json(&mut out, &self.backend);
        if let Some(batch) = &self.batch {
            out.push(',');
            push_key(&mut out, "batch");
            write_batch_json(&mut out, batch);
        }
        out.push(',');
        push_key(&mut out, "budget");
        write_counters_json(&mut out, &self.budget);
        out.push(',');
        push_opt_str(&mut out, "cancelReason", self.cancel_reason.as_deref());
        out.push(',');
        push_kv_str(
            &mut out,
            "decisionPathDigest",
            &self.decision_path_digest.to_text(),
        );
        out.push(',');
        push_opt_str(&mut out, "errorId", self.error_id.as_deref());
        out.push(',');
        push_kv_str(
            &mut out,
            "executionPlanDigest",
            &self.execution_plan_digest.to_text(),
        );
        out.push(',');
        push_key(&mut out, "inputRoots");
        out.push('[');
        for (idx, root) in self.input_roots.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_escaped_str(&mut out, &root.to_text());
        }
        out.push(']');
        out.push(',');
        push_kv_str(&mut out, "jobId", &self.job_id);
        out.push(',');
        push_kv_str(
            &mut out,
            "modelPackageRoot",
            &self.model_package_root.to_text(),
        );
        out.push(',');
        push_kv_str(
            &mut out,
            "numericPolicyDigest",
            &self.numeric_policy_digest.to_text(),
        );
        out.push(',');
        push_kv_str(
            &mut out,
            "operatorRegistryGeneration",
            &self.operator_registry_generation.to_text(),
        );
        out.push(',');
        push_key(&mut out, "operatorTraceDigest");
        match &self.operator_trace_digest {
            Some(d) => push_escaped_str(&mut out, &d.to_text()),
            None => out.push_str("null"),
        }
        out.push(',');
        push_kv_str(&mut out, "outcome", self.outcome.as_str());
        out.push(',');
        push_key(&mut out, "outputRoot");
        match &self.output_root {
            Some(d) => push_escaped_str(&mut out, &d.to_text()),
            None => out.push_str("null"),
        }
        out.push(',');
        push_kv_str(
            &mut out,
            "postprocessProgram",
            &self.postprocess_program.to_text(),
        );
        out.push(',');
        push_kv_str(
            &mut out,
            "preprocessProgram",
            &self.preprocess_program.to_text(),
        );
        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);
        out.push(',');
        push_key(&mut out, "shadowComparison");
        match &self.shadow_comparison {
            Some(sc) => write_shadow_json(&mut out, sc),
            None => out.push_str("null"),
        }
        out.push(',');
        push_key(&mut out, "usage");
        write_counters_json(&mut out, &self.usage);
        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/model_execution_receipt.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, ModelExecutionReceiptError> {
        let val = json_input::parse(text)
            .map_err(|e| ModelExecutionReceiptError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/model_execution_receipt.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, ModelExecutionReceiptError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "jobId",
            "inputRoots",
            "modelPackageRoot",
            "activationGeneration",
            "preprocessProgram",
            "postprocessProgram",
            "operatorRegistryGeneration",
            "executionPlanDigest",
            "backend",
            "batch",
            "numericPolicyDigest",
            "budget",
            "usage",
            "outcome",
            "cancelReason",
            "errorId",
            "outputRoot",
            "operatorTraceDigest",
            "decisionPathDigest",
            "shadowComparison",
        ];
        let obj = value.object().ok_or_else(|| {
            ModelExecutionReceiptError::MalformedPayload(
                "model_execution_receipt root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "model_execution_receipt")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(ModelExecutionReceiptError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let job_id = req_str(obj, "jobId")?.to_owned();
        let roots_arr = req_array(obj, "inputRoots")?;
        if roots_arr.is_empty() || roots_arr.len() > MAX_MODEL_RECEIPT_INPUT_ROOTS {
            return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                "inputRoots must have 1..={MAX_MODEL_RECEIPT_INPUT_ROOTS} items"
            )));
        }
        let mut input_roots = Vec::with_capacity(roots_arr.len());
        for (idx, item) in roots_arr.iter().enumerate() {
            let raw = item.text().ok_or_else(|| {
                ModelExecutionReceiptError::MalformedPayload(format!(
                    "inputRoots[{idx}] must be string"
                ))
            })?;
            input_roots.push(ModelReceiptDigest::parse(raw)?);
        }

        let model_package_root = req_digest(obj, "modelPackageRoot")?;
        let activation_generation = req_digest(obj, "activationGeneration")?;
        let preprocess_program = req_digest(obj, "preprocessProgram")?;
        let postprocess_program = req_digest(obj, "postprocessProgram")?;
        let operator_registry_generation = req_digest(obj, "operatorRegistryGeneration")?;
        let execution_plan_digest = req_digest(obj, "executionPlanDigest")?;
        let backend = parse_backend_json(obj.get("backend").ok_or_else(|| {
            ModelExecutionReceiptError::MalformedPayload("missing backend".to_owned())
        })?)?;
        let batch = match obj.get("batch") {
            None => None,
            Some(v) => Some(parse_batch_json(v)?),
        };
        let numeric_policy_digest = req_digest(obj, "numericPolicyDigest")?;
        let budget = parse_counters_json(
            obj.get("budget").ok_or_else(|| {
                ModelExecutionReceiptError::MalformedPayload("missing budget".to_owned())
            })?,
            "budget",
        )?;
        let usage = parse_counters_json(
            obj.get("usage").ok_or_else(|| {
                ModelExecutionReceiptError::MalformedPayload("missing usage".to_owned())
            })?,
            "usage",
        )?;
        let outcome_str = req_str(obj, "outcome")?;
        let outcome = ModelExecutionOutcomeV1::parse(outcome_str).ok_or_else(|| {
            ModelExecutionReceiptError::MalformedPayload(format!("unknown outcome '{outcome_str}'"))
        })?;
        let cancel_reason = opt_nullable_str(obj, "cancelReason")?;
        let error_id = opt_nullable_str(obj, "errorId")?;
        let output_root = opt_nullable_digest(obj, "outputRoot")?;
        let operator_trace_digest = opt_nullable_digest(obj, "operatorTraceDigest")?;
        let decision_path_digest = req_digest(obj, "decisionPathDigest")?;
        let shadow_comparison = match obj.get("shadowComparison") {
            None | Some(Value::Null) => None,
            Some(v) => Some(parse_shadow_json(v)?),
        };

        let receipt = Self {
            job_id,
            input_roots,
            model_package_root,
            activation_generation,
            preprocess_program,
            postprocess_program,
            operator_registry_generation,
            execution_plan_digest,
            backend,
            batch,
            numeric_policy_digest,
            budget,
            usage,
            outcome,
            cancel_reason,
            error_id,
            output_root,
            operator_trace_digest,
            decision_path_digest,
            shadow_comparison,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

impl CanonicalEncode for ModelExecutionReceiptV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.job_id);
        encoder.u64(self.input_roots.len() as u64);
        for root in &self.input_roots {
            root.encode_canonical(encoder);
        }
        self.model_package_root.encode_canonical(encoder);
        self.activation_generation.encode_canonical(encoder);
        self.preprocess_program.encode_canonical(encoder);
        self.postprocess_program.encode_canonical(encoder);
        self.operator_registry_generation.encode_canonical(encoder);
        self.execution_plan_digest.encode_canonical(encoder);
        self.backend.encode_canonical(encoder);
        match &self.batch {
            Some(b) => {
                encoder.bool(true);
                b.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        self.numeric_policy_digest.encode_canonical(encoder);
        self.budget.encode_canonical(encoder);
        self.usage.encode_canonical(encoder);
        self.outcome.encode_canonical(encoder);
        match &self.cancel_reason {
            Some(r) => {
                encoder.bool(true);
                encoder.text(r);
            }
            None => encoder.bool(false),
        }
        match &self.error_id {
            Some(e) => {
                encoder.bool(true);
                encoder.text(e);
            }
            None => encoder.bool(false),
        }
        match &self.output_root {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        match &self.operator_trace_digest {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        self.decision_path_digest.encode_canonical(encoder);
        match &self.shadow_comparison {
            Some(sc) => {
                encoder.bool(true);
                sc.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ModelExecutionReceiptV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(ContractError::InvalidIdentifier);
        }
        let job_id_str = decoder.text()?;
        if job_id_str.is_empty() || job_id_str.len() > MAX_MODEL_RECEIPT_JOB_ID_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let job_id = job_id_str.to_owned();
        let root_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if root_count == 0
            || root_count > MAX_MODEL_RECEIPT_INPUT_ROOTS
            || root_count.saturating_mul(33) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut input_roots = Vec::with_capacity(root_count);
        for _ in 0..root_count {
            input_roots.push(ModelReceiptDigest::decode_canonical(decoder)?);
        }
        let model_package_root = ModelReceiptDigest::decode_canonical(decoder)?;
        let activation_generation = ModelReceiptDigest::decode_canonical(decoder)?;
        let preprocess_program = ModelReceiptDigest::decode_canonical(decoder)?;
        let postprocess_program = ModelReceiptDigest::decode_canonical(decoder)?;
        let operator_registry_generation = ModelReceiptDigest::decode_canonical(decoder)?;
        let execution_plan_digest = ModelReceiptDigest::decode_canonical(decoder)?;
        let backend = ModelBackendDescriptorV1::decode_canonical(decoder)?;
        let batch = if decoder.bool()? {
            Some(ModelBatchDescriptorV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let numeric_policy_digest = ModelReceiptDigest::decode_canonical(decoder)?;
        let budget = ModelResourceCountersV1::decode_canonical(decoder)?;
        let usage = ModelResourceCountersV1::decode_canonical(decoder)?;
        let outcome = ModelExecutionOutcomeV1::decode_canonical(decoder)?;
        let cancel_reason = if decoder.bool()? {
            let s = decoder.text()?;
            if s.is_empty() || s.len() > MAX_MODEL_RECEIPT_LONG_STR_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            Some(s.to_owned())
        } else {
            None
        };
        let error_id = if decoder.bool()? {
            let s = decoder.text()?;
            if s.is_empty() || s.len() > MAX_MODEL_RECEIPT_SHORT_STR_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            Some(s.to_owned())
        } else {
            None
        };
        let output_root = if decoder.bool()? {
            Some(ModelReceiptDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        let operator_trace_digest = if decoder.bool()? {
            Some(ModelReceiptDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        let decision_path_digest = ModelReceiptDigest::decode_canonical(decoder)?;
        let shadow_comparison = if decoder.bool()? {
            Some(ModelShadowComparisonV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let receipt = Self {
            job_id,
            input_roots,
            model_package_root,
            activation_generation,
            preprocess_program,
            postprocess_program,
            operator_registry_generation,
            execution_plan_digest,
            backend,
            batch,
            numeric_policy_digest,
            budget,
            usage,
            outcome,
            cancel_reason,
            error_id,
            output_root,
            operator_trace_digest,
            decision_path_digest,
            shadow_comparison,
        };
        receipt
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(receipt)
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(ModelExecutionReceiptV1::SCHEMA.as_bytes());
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

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
) -> Result<(), ModelExecutionReceiptError> {
    if val.is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(ModelExecutionReceiptError::MalformedPayload(format!(
            "{field} must be 1..={max_len} bytes without forbidden characters"
        )));
    }
    Ok(())
}

fn write_backend_json(out: &mut String, backend: &ModelBackendDescriptorV1) {
    out.push('{');
    push_key(out, "featureSet");
    out.push('[');
    for (idx, feat) in backend.feature_set.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, feat);
    }
    out.push(']');
    out.push(',');
    push_kv_str(out, "hardware", &backend.hardware);
    out.push(',');
    push_kv_str(out, "id", &backend.id);
    out.push(',');
    push_kv_str(out, "implementation", &backend.implementation);
    out.push('}');
}

fn write_batch_json(out: &mut String, batch: &ModelBatchDescriptorV1) {
    out.push('{');
    let mut first = true;
    if let Some(cls) = &batch.class {
        push_kv_str(out, "class", cls);
        first = false;
    }
    if let Some(digest) = &batch.shape_digest {
        if !first {
            out.push(',');
        }
        push_kv_str(out, "shapeDigest", &digest.to_text());
        first = false;
    }
    if let Some(sz) = batch.size {
        if !first {
            out.push(',');
        }
        push_key(out, "size");
        let _ = write!(out, "{sz}");
    }
    out.push('}');
}

fn write_counters_json(out: &mut String, counters: &ModelResourceCountersV1) {
    let _ = write!(
        out,
        "{{\"inputBytes\":{},\"outputBytes\":{},\"peakBytes\":{},\"wallNs\":{},\"workUnits\":{}}}",
        counters.input_bytes,
        counters.output_bytes,
        counters.peak_bytes,
        counters.wall_ns,
        counters.work_units,
    );
}

fn write_shadow_json(out: &mut String, sc: &ModelShadowComparisonV1) {
    out.push('{');
    let mut first = true;
    if let Some(dc) = &sc.divergence_class {
        push_kv_str(out, "divergenceClass", dc);
        first = false;
    }
    if let Some(metrics) = &sc.metrics {
        if !first {
            out.push(',');
        }
        push_key(out, "metrics");
        out.push('{');
        for (idx, (k, v)) in metrics.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_key(out, k);
            let normalized = if *v == 0.0 { 0.0 } else { *v };
            let _ = write!(out, "{normalized}");
        }
        out.push('}');
        first = false;
    }
    if let Some(id) = &sc.oracle_identity {
        if !first {
            out.push(',');
        }
        push_kv_str(out, "oracleIdentity", id);
        first = false;
    }
    if let Some(d) = &sc.oracle_output_digest {
        if !first {
            out.push(',');
        }
        push_kv_str(out, "oracleOutputDigest", &d.to_text());
    }
    out.push('}');
}

fn parse_backend_json(val: &Value) -> Result<ModelBackendDescriptorV1, ModelExecutionReceiptError> {
    const ALLOWED: &[&str] = &["id", "implementation", "hardware", "featureSet"];
    let obj = val.object().ok_or_else(|| {
        ModelExecutionReceiptError::MalformedPayload("backend must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "backend")?;
    let id = req_str(obj, "id")?.to_owned();
    let implementation = req_str(obj, "implementation")?.to_owned();
    let hardware = req_str(obj, "hardware")?.to_owned();
    let feats_arr = req_array(obj, "featureSet")?;
    if feats_arr.len() > MAX_MODEL_RECEIPT_FEATURES {
        return Err(ModelExecutionReceiptError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut feature_set = Vec::with_capacity(feats_arr.len());
    for (idx, item) in feats_arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            ModelExecutionReceiptError::MalformedPayload(format!(
                "backend.featureSet[{idx}] must be string"
            ))
        })?;
        feature_set.push(s.to_owned());
    }
    let desc = ModelBackendDescriptorV1 {
        id,
        implementation,
        hardware,
        feature_set,
    };
    desc.validate()?;
    Ok(desc)
}

fn parse_batch_json(val: &Value) -> Result<ModelBatchDescriptorV1, ModelExecutionReceiptError> {
    const ALLOWED: &[&str] = &["class", "size", "shapeDigest"];
    let obj = val.object().ok_or_else(|| {
        ModelExecutionReceiptError::MalformedPayload("batch must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "batch")?;
    let class = match obj.get("class") {
        None => None,
        Some(v) => Some(
            v.text()
                .ok_or_else(|| {
                    ModelExecutionReceiptError::MalformedPayload(
                        "batch.class must be string".to_owned(),
                    )
                })?
                .to_owned(),
        ),
    };
    let size = match obj.get("size") {
        None => None,
        Some(v) => Some(parse_json_u64(v, "batch.size")?),
    };
    let shape_digest = match obj.get("shapeDigest") {
        None => None,
        Some(v) => {
            let s = v.text().ok_or_else(|| {
                ModelExecutionReceiptError::MalformedPayload(
                    "batch.shapeDigest must be string".to_owned(),
                )
            })?;
            Some(ModelReceiptDigest::parse(s)?)
        }
    };
    let batch = ModelBatchDescriptorV1 {
        class,
        size,
        shape_digest,
    };
    batch.validate()?;
    Ok(batch)
}

fn parse_counters_json(
    val: &Value,
    ctx: &str,
) -> Result<ModelResourceCountersV1, ModelExecutionReceiptError> {
    const ALLOWED: &[&str] = &[
        "inputBytes",
        "outputBytes",
        "peakBytes",
        "workUnits",
        "wallNs",
    ];
    let obj = val.object().ok_or_else(|| {
        ModelExecutionReceiptError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, ctx)?;
    Ok(ModelResourceCountersV1 {
        input_bytes: req_u64(obj, "inputBytes", ctx)?,
        output_bytes: req_u64(obj, "outputBytes", ctx)?,
        peak_bytes: req_u64(obj, "peakBytes", ctx)?,
        work_units: req_u64(obj, "workUnits", ctx)?,
        wall_ns: req_u64(obj, "wallNs", ctx)?,
    })
}

fn parse_shadow_json(val: &Value) -> Result<ModelShadowComparisonV1, ModelExecutionReceiptError> {
    const ALLOWED: &[&str] = &[
        "oracleIdentity",
        "oracleOutputDigest",
        "divergenceClass",
        "metrics",
    ];
    let obj = val.object().ok_or_else(|| {
        ModelExecutionReceiptError::MalformedPayload(
            "shadowComparison must be JSON object or null".to_owned(),
        )
    })?;
    reject_unknown_keys(obj, ALLOWED, "shadowComparison")?;
    let oracle_identity = match obj.get("oracleIdentity") {
        None => None,
        Some(v) => Some(
            v.text()
                .ok_or_else(|| {
                    ModelExecutionReceiptError::MalformedPayload(
                        "shadowComparison.oracleIdentity must be string".to_owned(),
                    )
                })?
                .to_owned(),
        ),
    };
    let oracle_output_digest = match obj.get("oracleOutputDigest") {
        None => None,
        Some(v) => {
            let s = v.text().ok_or_else(|| {
                ModelExecutionReceiptError::MalformedPayload(
                    "shadowComparison.oracleOutputDigest must be string".to_owned(),
                )
            })?;
            Some(ModelReceiptDigest::parse(s)?)
        }
    };
    let divergence_class = match obj.get("divergenceClass") {
        None => None,
        Some(v) => Some(
            v.text()
                .ok_or_else(|| {
                    ModelExecutionReceiptError::MalformedPayload(
                        "shadowComparison.divergenceClass must be string".to_owned(),
                    )
                })?
                .to_owned(),
        ),
    };
    let metrics = match obj.get("metrics") {
        None => None,
        Some(v) => {
            let mobj = v.object().ok_or_else(|| {
                ModelExecutionReceiptError::MalformedPayload(
                    "shadowComparison.metrics must be JSON object".to_owned(),
                )
            })?;
            if mobj.len() > MAX_MODEL_RECEIPT_SHADOW_METRICS {
                return Err(ModelExecutionReceiptError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut map = BTreeMap::new();
            for (k, mv) in mobj {
                let n = match mv {
                    Value::Number(raw) => raw.parse::<f64>().map_err(|_| {
                        ModelExecutionReceiptError::MalformedPayload(format!(
                            "shadowComparison.metrics['{k}'] must be a valid JSON number"
                        ))
                    })?,
                    _ => {
                        return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                            "shadowComparison.metrics['{k}'] must be a JSON number"
                        )));
                    }
                };
                if !n.is_finite() {
                    return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                        "shadowComparison.metrics['{k}'] must be finite"
                    )));
                }
                let normalized = if n == 0.0 { 0.0 } else { n };
                map.insert(k.clone(), normalized);
            }
            Some(map)
        }
    };
    let sc = ModelShadowComparisonV1 {
        oracle_identity,
        oracle_output_digest,
        divergence_class,
        metrics,
    };
    sc.validate()?;
    Ok(sc)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModelExecutionReceiptError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ModelExecutionReceiptError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, ModelExecutionReceiptError> {
    obj.get(key)
        .ok_or_else(|| ModelExecutionReceiptError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| {
            ModelExecutionReceiptError::MalformedPayload(format!("{key} must be string"))
        })
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a [Value], ModelExecutionReceiptError> {
    obj.get(key)
        .ok_or_else(|| ModelExecutionReceiptError::MalformedPayload(format!("missing {key}")))?
        .array()
        .ok_or_else(|| ModelExecutionReceiptError::MalformedPayload(format!("{key} must be array")))
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<ModelReceiptDigest, ModelExecutionReceiptError> {
    ModelReceiptDigest::parse(req_str(obj, key)?)
}

fn opt_nullable_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<String>, ModelExecutionReceiptError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ModelExecutionReceiptError::MalformedPayload(format!(
            "{key} must be string or null"
        ))),
    }
}

fn opt_nullable_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<ModelReceiptDigest>, ModelExecutionReceiptError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(ModelReceiptDigest::parse(s)?)),
        Some(_) => Err(ModelExecutionReceiptError::MalformedPayload(format!(
            "{key} must be digest string or null"
        ))),
    }
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, ModelExecutionReceiptError> {
    let val = obj.get(key).ok_or_else(|| {
        ModelExecutionReceiptError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    parse_json_u64(val, &format!("{ctx}.{key}"))
}

fn parse_json_u64(val: &Value, field: &str) -> Result<u64, ModelExecutionReceiptError> {
    match val {
        Value::Number(raw) => raw.parse::<u64>().map_err(|_| {
            ModelExecutionReceiptError::MalformedPayload(format!(
                "{field} must be unsigned integer"
            ))
        }),
        _ => Err(ModelExecutionReceiptError::MalformedPayload(format!(
            "{field} must be integer"
        ))),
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

fn push_opt_str(out: &mut String, key: &str, val: Option<&str>) {
    push_key(out, key);
    match val {
        Some(s) => push_escaped_str(out, s),
        None => out.push_str("null"),
    }
}
