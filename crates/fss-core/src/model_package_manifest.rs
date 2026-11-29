#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical contract, versioned checksummed binary wire
//! envelope (`FSSMPM01`), strict sorted-key JSON codec, and immutable-root compatibility verifier
//! for `SCHEMA-MODEL-PACKAGE-001` (`fss.model_package_manifest.v1`).
//!
//! Semantic plane: `"authority"` (model authority/package). A model package manifest pins
//! immutable model package contents and qualification roots only; it NEVER grants effect
//! authority (`grants_effect_authority() == false`).
//!
//! Compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-MODEL-PACKAGE-001`):
//! "immutable package root; operator/tensor/preprocess/numeric/license identities preserved".

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};

/// Magic 8-byte header for canonical `ModelPackageManifestV1` binary wire envelopes.
pub const MODEL_PACKAGE_MANIFEST_WIRE_MAGIC: [u8; 8] = *b"FSSMPM01";
/// Current format version for `ModelPackageManifestV1` binary wire envelopes.
pub const MODEL_PACKAGE_MANIFEST_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `ModelPackageManifestV1` binary wire bytes (2 MiB).
pub const MAX_MODEL_PACKAGE_WIRE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum byte length of `modelId` (`^MOD-[A-Z0-9-]+$`).
pub const MAX_MODEL_PACKAGE_ID_BYTES: usize = 128;
/// Maximum byte length of `modelFamily`, `upstreamRevision`, `spdxOrIdentity`, `outputSchema`,
/// and graph input/output names (`schemas/model_package_manifest.v1.json`).
pub const MAX_MODEL_PACKAGE_256_BYTES: usize = 256;
/// Maximum byte length of `source.identity`, `license.restrictions[*]`, and `tensors[*].name`.
pub const MAX_MODEL_PACKAGE_512_BYTES: usize = 512;
/// Maximum byte length of `numericPolicy.*` and `operatorRegistry.requiredOperators[*]`.
pub const MAX_MODEL_PACKAGE_128_BYTES: usize = 128;
/// Maximum byte length of `tensors[*].layout`.
pub const MAX_MODEL_PACKAGE_LAYOUT_BYTES: usize = 64;
/// Maximum byte length of `qualification.knownLimitations[*]`.
pub const MAX_MODEL_PACKAGE_LIMITATION_BYTES: usize = 1024;
/// Maximum `source.artifactDigests` count.
pub const MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS: usize = 65_536;
/// Maximum `license.restrictions` count.
pub const MAX_MODEL_PACKAGE_RESTRICTIONS: usize = 128;
/// Maximum `operatorRegistry.requiredOperators` count.
pub const MAX_MODEL_PACKAGE_OPERATORS: usize = 8192;
/// Maximum `graph.inputNames` / `graph.outputNames` count.
pub const MAX_MODEL_PACKAGE_IO_NAMES: usize = 256;
/// Maximum `tensors` count.
pub const MAX_MODEL_PACKAGE_TENSORS: usize = 262_144;
/// Maximum `tensors[*].shape` rank (`schemas/model_package_manifest.v1.json`).
pub const MAX_MODEL_PACKAGE_TENSOR_RANK: usize = 16;
/// Maximum `tensors[*].quantization` map keys.
pub const MAX_MODEL_PACKAGE_QUANT_KEYS: usize = 64;
/// Maximum `qualification.knownLimitations` count.
pub const MAX_MODEL_PACKAGE_LIMITATIONS: usize = 4096;

/// Typed error returned by `ModelPackageManifestV1` validation, wire/JSON codecs, and
/// immutable-root compatibility verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModelPackageManifestError {
    /// Binary wire header magic did not match `FSSMPM01`.
    BadMagic([u8; 8]),
    /// Binary wire format version is unsupported.
    UnsupportedVersion(u32),
    /// Wire envelope was truncated before header, payload, or trailing checksum.
    Truncated,
    /// Trailing unconsumed bytes followed the declared payload.
    TrailingBytes,
    /// Wire envelope exceeded `MAX_MODEL_PACKAGE_WIRE_BYTES`.
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Trailing domain-separated SHA-256 checksum verification failed.
    ChecksumMismatch,
    /// JSON `schema` field did not equal `fss.model_package_manifest.v1`.
    SchemaMismatch {
        /// Expected canonical schema identity.
        expected: &'static str,
        /// Observed schema string.
        observed: String,
    },
    /// Mutable `"latest"` alias is strictly forbidden in model package identities/revisions.
    LatestAliasForbidden(String),
    /// License approval gate failure during activation/successor verification.
    LicenseNotApproved(String),
    /// Structural JSON, regex, digest, duplicate, or field bound violation.
    MalformedPayload(String),
    /// Immutable package-root or operator/tensor/preprocess/numeric/license identity drift.
    CompatibilityViolation(String),
    /// Underlying canonical/contract codec error.
    Contract(ContractError),
}

impl ModelPackageManifestError {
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
            Self::LicenseNotApproved(_) => "ERR-MODEL-PACKAGE-LICENSE-001",
            Self::CompatibilityViolation(_) => "ERR-MODEL-GENERATION-001",
            Self::LatestAliasForbidden(_) | Self::MalformedPayload(_) | Self::Contract(_) => {
                "ERR-MODEL-PACKAGE-INVALID-001"
            }
        }
    }

    /// Typed recovery classification for callers handling manifest failures.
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
            | Self::LatestAliasForbidden(_)
            | Self::LicenseNotApproved(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for ModelPackageManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(m) => write!(f, "invalid model package manifest wire magic: {m:?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported model package manifest wire version: {v}")
            }
            Self::Truncated => write!(f, "truncated model package manifest wire envelope"),
            Self::TrailingBytes => {
                write!(f, "trailing bytes in model package manifest wire envelope")
            }
            Self::Oversized { limit, actual } => {
                write!(f, "model package manifest wire {actual} exceeds {limit}")
            }
            Self::ChecksumMismatch => {
                write!(f, "model package manifest wire checksum mismatch")
            }
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "model package manifest schema mismatch: expected {expected}, observed {observed}"
            ),
            Self::LatestAliasForbidden(field) => {
                write!(f, "mutable 'latest' alias forbidden in {field}")
            }
            Self::LicenseNotApproved(spdx) => {
                write!(f, "model package license '{spdx}' is not useApproved")
            }
            Self::MalformedPayload(msg) => write!(f, "malformed model package manifest: {msg}"),
            Self::CompatibilityViolation(msg) => {
                write!(f, "model package manifest compatibility violation: {msg}")
            }
            Self::Contract(err) => write!(f, "contract error: {err}"),
        }
    }
}

impl Error for ModelPackageManifestError {}

impl From<ContractError> for ModelPackageManifestError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Complete nine-variant tensor element dtype enum from `schemas/model_package_manifest.v1.json`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ModelTensorDtypeV1 {
    /// 32-bit IEEE-754 float.
    F32,
    /// 16-bit IEEE-754 float.
    F16,
    /// 16-bit bfloat16.
    Bf16,
    /// Signed 8-bit integer.
    I8,
    /// Unsigned 8-bit integer.
    U8,
    /// Signed 16-bit integer.
    I16,
    /// Signed 32-bit integer.
    I32,
    /// Signed 64-bit integer.
    I64,
    /// Boolean tensor element.
    Bool,
}

impl ModelTensorDtypeV1 {
    /// Exact schema string spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F32 => "f32",
            Self::F16 => "f16",
            Self::Bf16 => "bf16",
            Self::I8 => "i8",
            Self::U8 => "u8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::Bool => "bool",
        }
    }

    /// Parses a dtype from its exact schema spelling.
    #[must_use]
    pub fn parse(token: &str) -> Option<Self> {
        match token {
            "f32" => Some(Self::F32),
            "f16" => Some(Self::F16),
            "bf16" => Some(Self::Bf16),
            "i8" => Some(Self::I8),
            "u8" => Some(Self::U8),
            "i16" => Some(Self::I16),
            "i32" => Some(Self::I32),
            "i64" => Some(Self::I64),
            "bool" => Some(Self::Bool),
            _ => None,
        }
    }
}

impl CanonicalEncode for ModelTensorDtypeV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

impl CanonicalDecode for ModelTensorDtypeV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::parse(decoder.text()?).ok_or(ContractError::InvalidIdentifier)
    }
}

/// Scalar value inside optional `tensors[*].quantization` object (`additionalProperties: true`).
#[derive(Clone, Debug)]
pub enum ModelQuantizationParamV1 {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Exact signed 64-bit integer.
    Integer(i64),
    /// Finite IEEE-754 float (canonicalized so `-0.0` equals `0.0`).
    Float(f64),
    /// Bounded UTF-8 text without control/bidi characters.
    Text(String),
}

impl PartialEq for ModelQuantizationParamV1 {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Integer(a), Self::Integer(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => canonical_f64_bits(*a) == canonical_f64_bits(*b),
            (Self::Text(a), Self::Text(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for ModelQuantizationParamV1 {}

impl ModelQuantizationParamV1 {
    /// Validates finiteness and text length/character bounds.
    pub fn validate(&self, key: &str) -> Result<(), ModelPackageManifestError> {
        match self {
            Self::Null | Self::Bool(_) | Self::Integer(_) => Ok(()),
            Self::Float(v) => {
                if v.is_finite() {
                    Ok(())
                } else {
                    Err(ModelPackageManifestError::MalformedPayload(format!(
                        "tensor quantization['{key}'] float must be finite"
                    )))
                }
            }
            Self::Text(s) => {
                if s.len() > MAX_MODEL_PACKAGE_256_BYTES || has_forbidden_char(s) {
                    return Err(ModelPackageManifestError::MalformedPayload(format!(
                        "tensor quantization['{key}'] text violates length or character bounds"
                    )));
                }
                Ok(())
            }
        }
    }
}

impl CanonicalEncode for ModelQuantizationParamV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        match self {
            Self::Null => encoder.u8(0),
            Self::Bool(b) => {
                encoder.u8(1);
                encoder.bool(*b);
            }
            Self::Integer(i) => {
                encoder.u8(2);
                encoder.u64(i.cast_unsigned());
            }
            Self::Float(f) => {
                encoder.u8(3);
                encoder.u64(canonical_f64_bits(*f));
            }
            Self::Text(s) => {
                encoder.u8(4);
                encoder.text(s);
            }
        }
    }
}

impl CanonicalDecode for ModelQuantizationParamV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            0 => Ok(Self::Null),
            1 => Ok(Self::Bool(decoder.bool()?)),
            2 => Ok(Self::Integer(decoder.u64()?.cast_signed())),
            3 => {
                let bits = decoder.u64()?;
                let f = f64::from_bits(bits);
                if !f.is_finite() {
                    return Err(ContractError::InvalidIdentifier);
                }
                if f == 0.0 && bits != 0.0_f64.to_bits() {
                    return Err(ContractError::NonCanonicalOrdering);
                }
                Ok(Self::Float(f))
            }
            4 => {
                let s = decoder.text()?;
                if s.len() > MAX_MODEL_PACKAGE_256_BYTES || has_forbidden_char(s) {
                    return Err(ContractError::InvalidIdentifier);
                }
                Ok(Self::Text(s.to_owned()))
            }
            tag => Err(ContractError::UnknownEntryTag(tag)),
        }
    }
}

/// Upstream source provenance (`schemas/model_package_manifest.v1.json#/properties/source`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageSourceV1 {
    /// Upstream repository/origin identity (`1..=512`).
    pub identity: String,
    /// Unique non-empty content digests of all upstream artifacts (`1..=65536`).
    pub artifact_digests: Vec<ContentDigest>,
    /// Optional pinned upstream commit/tag revision (`<= 256`, never `"latest"`).
    pub upstream_revision: Option<String>,
}

impl ModelPackageSourceV1 {
    /// Validates source identity, unique artifact digests, and non-latest upstream revision.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        check_nonempty_str(
            &self.identity,
            MAX_MODEL_PACKAGE_512_BYTES,
            "source.identity",
        )?;
        if self.artifact_digests.is_empty()
            || self.artifact_digests.len() > MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS
        {
            return Err(ModelPackageManifestError::MalformedPayload(format!(
                "source.artifactDigests must have 1..={MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        for d in &self.artifact_digests {
            if !seen.insert(*d) {
                return Err(ModelPackageManifestError::MalformedPayload(format!(
                    "duplicate digest '{}' in source.artifactDigests",
                    d.to_text()
                )));
            }
        }
        if let Some(rev) = &self.upstream_revision {
            if rev.len() > MAX_MODEL_PACKAGE_256_BYTES || has_forbidden_char(rev) {
                return Err(ModelPackageManifestError::MalformedPayload(
                    "source.upstreamRevision violates length or character bounds".to_owned(),
                ));
            }
            if contains_latest_alias(rev) {
                return Err(ModelPackageManifestError::LatestAliasForbidden(
                    "source.upstreamRevision".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageSourceV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.identity);
        encoder.u64(self.artifact_digests.len() as u64);
        for d in &self.artifact_digests {
            d.encode_canonical(encoder);
        }
        match &self.upstream_revision {
            Some(r) => {
                encoder.bool(true);
                encoder.text(r);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ModelPackageSourceV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let id_str = decoder.text()?;
        if id_str.trim().is_empty() || id_str.len() > MAX_MODEL_PACKAGE_512_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let identity = id_str.to_owned();
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count == 0
            || count > MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS
            || count.saturating_mul(33) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut artifact_digests = Vec::with_capacity(count);
        for _ in 0..count {
            artifact_digests.push(ContentDigest::decode_canonical(decoder)?);
        }
        let upstream_revision = if decoder.bool()? {
            let rev = decoder.text()?;
            if rev.len() > MAX_MODEL_PACKAGE_256_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            Some(rev.to_owned())
        } else {
            None
        };
        let src = Self {
            identity,
            artifact_digests,
            upstream_revision,
        };
        src.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(src)
    }
}

/// License governance record (`schemas/model_package_manifest.v1.json#/properties/license`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageLicenseV1 {
    /// SPDX expression or license identity (`1..=256`).
    pub spdx_or_identity: String,
    /// Optional content digest of full license text.
    pub text_digest: Option<ContentDigest>,
    /// Explicit approval boolean for surveillance deployment use.
    pub use_approved: bool,
    /// Optional restrictions list (`0..=128`, items `<= 512`).
    pub restrictions: Vec<String>,
}

impl ModelPackageLicenseV1 {
    /// Validates license identity and restriction bounds.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        check_nonempty_str(
            &self.spdx_or_identity,
            MAX_MODEL_PACKAGE_256_BYTES,
            "license.spdxOrIdentity",
        )?;
        if self.restrictions.len() > MAX_MODEL_PACKAGE_RESTRICTIONS {
            return Err(ModelPackageManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (idx, r) in self.restrictions.iter().enumerate() {
            if r.len() > MAX_MODEL_PACKAGE_512_BYTES || has_forbidden_char(r) {
                return Err(ModelPackageManifestError::MalformedPayload(format!(
                    "license.restrictions[{idx}] violates length or character bounds"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageLicenseV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.spdx_or_identity);
        match self.text_digest {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
        encoder.bool(self.use_approved);
        encoder.u64(self.restrictions.len() as u64);
        for r in &self.restrictions {
            encoder.text(r);
        }
    }
}

impl CanonicalDecode for ModelPackageLicenseV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let spdx = decoder.text()?;
        if spdx.trim().is_empty() || spdx.len() > MAX_MODEL_PACKAGE_256_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let spdx_or_identity = spdx.to_owned();
        let text_digest = if decoder.bool()? {
            Some(ContentDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        let use_approved = decoder.bool()?;
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count > MAX_MODEL_PACKAGE_RESTRICTIONS || count.saturating_mul(4) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut restrictions = Vec::with_capacity(count);
        for _ in 0..count {
            let r = decoder.text()?;
            if r.len() > MAX_MODEL_PACKAGE_512_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            restrictions.push(r.to_owned());
        }
        let lic = Self {
            spdx_or_identity,
            text_digest,
            use_approved,
            restrictions,
        };
        lic.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(lic)
    }
}

/// Operator registry requirement pin
/// (`schemas/model_package_manifest.v1.json#/properties/operatorRegistry`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageOperatorRegistryV1 {
    /// Frozen operator registry generation digest.
    pub generation: ContentDigest,
    /// Required operator stable IDs (`0..=8192`, each matching `^OP-[A-Z0-9-]+$`, unique).
    pub required_operators: Vec<String>,
}

impl ModelPackageOperatorRegistryV1 {
    /// Validates operator ID patterns, uniqueness, and count bounds.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        if self.required_operators.len() > MAX_MODEL_PACKAGE_OPERATORS {
            return Err(ModelPackageManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen = BTreeSet::new();
        for (idx, op) in self.required_operators.iter().enumerate() {
            if !is_operator_id(op) {
                return Err(ModelPackageManifestError::MalformedPayload(format!(
                    "operatorRegistry.requiredOperators[{idx}] '{op}' fails ^OP-[A-Z0-9-]+$"
                )));
            }
            if !seen.insert(op.as_str()) {
                return Err(ModelPackageManifestError::MalformedPayload(format!(
                    "duplicate operator '{op}' in operatorRegistry.requiredOperators"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageOperatorRegistryV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.generation.encode_canonical(encoder);
        encoder.u64(self.required_operators.len() as u64);
        for op in &self.required_operators {
            encoder.text(op);
        }
    }
}

impl CanonicalDecode for ModelPackageOperatorRegistryV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let generation = ContentDigest::decode_canonical(decoder)?;
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count > MAX_MODEL_PACKAGE_OPERATORS || count.saturating_mul(8) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut required_operators = Vec::with_capacity(count);
        for _ in 0..count {
            let op = decoder.text()?;
            if !is_operator_id(op) {
                return Err(ContractError::InvalidIdentifier);
            }
            required_operators.push(op.to_owned());
        }
        let reg = Self {
            generation,
            required_operators,
        };
        reg.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(reg)
    }
}

/// Computation graph commitment (`schemas/model_package_manifest.v1.json#/properties/graph`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageGraphV1 {
    /// Content digest of canonical Model IR graph.
    pub graph_digest: ContentDigest,
    /// Unique declared graph input tensor names (`0..=256`, each `1..=256`).
    pub input_names: Vec<String>,
    /// Unique declared graph output tensor names (`0..=256`, each `1..=256`).
    pub output_names: Vec<String>,
}

impl ModelPackageGraphV1 {
    /// Validates unique non-empty input/output tensor names and count bounds.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        validate_unique_names(&self.input_names, "graph.inputNames")?;
        validate_unique_names(&self.output_names, "graph.outputNames")?;
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageGraphV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.graph_digest.encode_canonical(encoder);
        encoder.u64(self.input_names.len() as u64);
        for n in &self.input_names {
            encoder.text(n);
        }
        encoder.u64(self.output_names.len() as u64);
        for n in &self.output_names {
            encoder.text(n);
        }
    }
}

impl CanonicalDecode for ModelPackageGraphV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let graph_digest = ContentDigest::decode_canonical(decoder)?;
        let input_names = decode_bounded_names(decoder)?;
        let output_names = decode_bounded_names(decoder)?;
        let graph = Self {
            graph_digest,
            input_names,
            output_names,
        };
        graph
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(graph)
    }
}

/// Content-addressed tensor weight entry
/// (`schemas/model_package_manifest.v1.json#/properties/tensors/items`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageTensorV1 {
    /// Unique tensor name (`1..=512`).
    pub name: String,
    /// Exact content digest of raw tensor bytes.
    pub digest: ContentDigest,
    /// Tensor scalar dtype.
    pub dtype: ModelTensorDtypeV1,
    /// Tensor dimensions (`0..=16`).
    pub shape: Vec<u64>,
    /// Memory layout tag (`1..=64`, e.g. `row_major`, `NCHW`).
    pub layout: String,
    /// Exact byte length of serialized tensor buffer.
    pub byte_length: u64,
    /// Optional quantization metadata map (`<= 64` scalar parameters).
    pub quantization: Option<BTreeMap<String, ModelQuantizationParamV1>>,
}

impl ModelPackageTensorV1 {
    /// Validates tensor name, layout, shape rank/non-overflow, and quantization parameters.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        check_nonempty_str(&self.name, MAX_MODEL_PACKAGE_512_BYTES, "tensor.name")?;
        check_nonempty_str(
            &self.layout,
            MAX_MODEL_PACKAGE_LAYOUT_BYTES,
            "tensor.layout",
        )?;
        if self.shape.len() > MAX_MODEL_PACKAGE_TENSOR_RANK {
            return Err(ModelPackageManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut elems: u128 = 1;
        for &dim in &self.shape {
            elems = elems.checked_mul(u128::from(dim)).ok_or_else(|| {
                ModelPackageManifestError::MalformedPayload(format!(
                    "tensor '{}' shape element count overflows u128",
                    self.name
                ))
            })?;
        }
        if let Some(qmap) = &self.quantization {
            if qmap.len() > MAX_MODEL_PACKAGE_QUANT_KEYS {
                return Err(ModelPackageManifestError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            for (k, v) in qmap {
                if k.trim().is_empty()
                    || k.len() > MAX_MODEL_PACKAGE_128_BYTES
                    || has_forbidden_char(k)
                {
                    return Err(ModelPackageManifestError::MalformedPayload(format!(
                        "tensor '{}' quantization key '{k}' violates bounds",
                        self.name
                    )));
                }
                v.validate(k)?;
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageTensorV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.name);
        self.digest.encode_canonical(encoder);
        self.dtype.encode_canonical(encoder);
        encoder.u64(self.shape.len() as u64);
        for &dim in &self.shape {
            encoder.u64(dim);
        }
        encoder.text(&self.layout);
        encoder.u64(self.byte_length);
        match &self.quantization {
            Some(qmap) => {
                encoder.bool(true);
                encoder.u64(qmap.len() as u64);
                for (k, v) in qmap {
                    encoder.text(k);
                    v.encode_canonical(encoder);
                }
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ModelPackageTensorV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let name_str = decoder.text()?;
        if name_str.trim().is_empty() || name_str.len() > MAX_MODEL_PACKAGE_512_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let name = name_str.to_owned();
        let digest = ContentDigest::decode_canonical(decoder)?;
        let dtype = ModelTensorDtypeV1::decode_canonical(decoder)?;
        let rank =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if rank > MAX_MODEL_PACKAGE_TENSOR_RANK || rank.saturating_mul(8) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut shape = Vec::with_capacity(rank);
        for _ in 0..rank {
            shape.push(decoder.u64()?);
        }
        let layout_str = decoder.text()?;
        if layout_str.trim().is_empty() || layout_str.len() > MAX_MODEL_PACKAGE_LAYOUT_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let layout = layout_str.to_owned();
        let byte_length = decoder.u64()?;
        let quantization = if decoder.bool()? {
            let qcount =
                usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
            if qcount > MAX_MODEL_PACKAGE_QUANT_KEYS
                || qcount.saturating_mul(5) > decoder.remaining()
            {
                return Err(ContractError::CountBoundExceeded);
            }
            let mut qmap = BTreeMap::new();
            let mut prev_k: Option<String> = None;
            for _ in 0..qcount {
                let k_str = decoder.text()?;
                if k_str.trim().is_empty() || k_str.len() > MAX_MODEL_PACKAGE_128_BYTES {
                    return Err(ContractError::InvalidIdentifier);
                }
                let k = k_str.to_owned();
                if prev_k.as_deref().is_some_and(|p| p >= k.as_str()) {
                    return Err(ContractError::NonCanonicalOrdering);
                }
                let v = ModelQuantizationParamV1::decode_canonical(decoder)?;
                prev_k = Some(k.clone());
                qmap.insert(k, v);
            }
            Some(qmap)
        } else {
            None
        };
        let tensor = Self {
            name,
            digest,
            dtype,
            shape,
            layout,
            byte_length,
            quantization,
        };
        tensor
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(tensor)
    }
}

/// Deterministic numeric semantics policy
/// (`schemas/model_package_manifest.v1.json#/properties/numericPolicy`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageNumericPolicyV1 {
    /// Rounding mode (`1..=128`, e.g. `round_to_nearest_even`).
    pub rounding: String,
    /// Overflow policy (`1..=128`, e.g. `saturate` or `ieee754_inf`).
    pub overflow: String,
    /// NaN handling (`1..=128`, e.g. `canonical_qnan_fail_closed`).
    pub nan: String,
    /// Reduction summation order (`1..=128`, e.g. `fixed_left_to_right_no_fma`).
    pub reduction_order: String,
    /// Optional quantization calibration generation digest.
    pub quantization_generation: Option<ContentDigest>,
}

impl ModelPackageNumericPolicyV1 {
    /// Validates all numeric policy identifiers.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        check_nonempty_str(
            &self.rounding,
            MAX_MODEL_PACKAGE_128_BYTES,
            "numericPolicy.rounding",
        )?;
        check_nonempty_str(
            &self.overflow,
            MAX_MODEL_PACKAGE_128_BYTES,
            "numericPolicy.overflow",
        )?;
        check_nonempty_str(&self.nan, MAX_MODEL_PACKAGE_128_BYTES, "numericPolicy.nan")?;
        check_nonempty_str(
            &self.reduction_order,
            MAX_MODEL_PACKAGE_128_BYTES,
            "numericPolicy.reductionOrder",
        )?;
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageNumericPolicyV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.rounding);
        encoder.text(&self.overflow);
        encoder.text(&self.nan);
        encoder.text(&self.reduction_order);
        match self.quantization_generation {
            Some(d) => {
                encoder.bool(true);
                d.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }
}

impl CanonicalDecode for ModelPackageNumericPolicyV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let decode_bounded_128 = |d: &mut CanonicalDecoder<'_>| -> Result<String, ContractError> {
            let s = d.text()?;
            if s.trim().is_empty() || s.len() > MAX_MODEL_PACKAGE_128_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            Ok(s.to_owned())
        };
        let rounding = decode_bounded_128(decoder)?;
        let overflow = decode_bounded_128(decoder)?;
        let nan = decode_bounded_128(decoder)?;
        let reduction_order = decode_bounded_128(decoder)?;
        let quantization_generation = if decoder.bool()? {
            Some(ContentDigest::decode_canonical(decoder)?)
        } else {
            None
        };
        let policy = Self {
            rounding,
            overflow,
            nan,
            reduction_order,
            quantization_generation,
        };
        policy
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(policy)
    }
}

/// Hard resource envelope (`schemas/model_package_manifest.v1.json#/properties/resourceEnvelope`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModelPackageResourceEnvelopeV1 {
    /// Maximum input bytes per invocation.
    pub max_input_bytes: u64,
    /// Maximum output bytes per invocation.
    pub max_output_bytes: u64,
    /// Maximum peak RAM bytes per invocation.
    pub max_peak_bytes: u64,
    /// Maximum computational work units per invocation.
    pub max_work_units: u64,
    /// Maximum wall-clock nanoseconds per invocation.
    pub max_wall_ns: u64,
}

impl CanonicalEncode for ModelPackageResourceEnvelopeV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.max_input_bytes);
        encoder.u64(self.max_output_bytes);
        encoder.u64(self.max_peak_bytes);
        encoder.u64(self.max_work_units);
        encoder.u64(self.max_wall_ns);
    }
}

impl CanonicalDecode for ModelPackageResourceEnvelopeV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            max_input_bytes: decoder.u64()?,
            max_output_bytes: decoder.u64()?,
            max_peak_bytes: decoder.u64()?,
            max_work_units: decoder.u64()?,
            max_wall_ns: decoder.u64()?,
        })
    }
}

/// Qualification proof roots (`schemas/model_package_manifest.v1.json#/properties/qualification`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageQualificationV1 {
    /// Reference input/output vector bundle root digest.
    pub reference_vector_root: ContentDigest,
    /// Operator coverage proof root digest.
    pub operator_coverage_root: ContentDigest,
    /// Quality qualification receipt root digest.
    pub quality_receipt_root: ContentDigest,
    /// Explicit known limitations (`0..=4096`, each `<= 1024`).
    pub known_limitations: Vec<String>,
}

impl ModelPackageQualificationV1 {
    /// Validates known-limitation bounds.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        if self.known_limitations.len() > MAX_MODEL_PACKAGE_LIMITATIONS {
            return Err(ModelPackageManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        for (idx, lim) in self.known_limitations.iter().enumerate() {
            if lim.len() > MAX_MODEL_PACKAGE_LIMITATION_BYTES || has_forbidden_char(lim) {
                return Err(ModelPackageManifestError::MalformedPayload(format!(
                    "qualification.knownLimitations[{idx}] violates length or character bounds"
                )));
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for ModelPackageQualificationV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.reference_vector_root.encode_canonical(encoder);
        self.operator_coverage_root.encode_canonical(encoder);
        self.quality_receipt_root.encode_canonical(encoder);
        encoder.u64(self.known_limitations.len() as u64);
        for lim in &self.known_limitations {
            encoder.text(lim);
        }
    }
}

impl CanonicalDecode for ModelPackageQualificationV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let reference_vector_root = ContentDigest::decode_canonical(decoder)?;
        let operator_coverage_root = ContentDigest::decode_canonical(decoder)?;
        let quality_receipt_root = ContentDigest::decode_canonical(decoder)?;
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if count > MAX_MODEL_PACKAGE_LIMITATIONS || count.saturating_mul(4) > decoder.remaining() {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut known_limitations = Vec::with_capacity(count);
        for _ in 0..count {
            let lim = decoder.text()?;
            if lim.len() > MAX_MODEL_PACKAGE_LIMITATION_BYTES {
                return Err(ContractError::InvalidIdentifier);
            }
            known_limitations.push(lim.to_owned());
        }
        let qual = Self {
            reference_vector_root,
            operator_coverage_root,
            quality_receipt_root,
            known_limitations,
        };
        qual.validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(qual)
    }
}

/// Canonical machine contract owning `SCHEMA-MODEL-PACKAGE-001` (`fss.model_package_manifest.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModelPackageManifestV1 {
    /// Immutable content-addressed package root digest.
    pub package_root: ContentDigest,
    /// Stable model identifier (`^MOD-[A-Z0-9-]+$`).
    pub model_id: String,
    /// Model architecture family (`1..=256`).
    pub model_family: String,
    /// Upstream provenance and artifact digests.
    pub source: ModelPackageSourceV1,
    /// License approval and restrictions record.
    pub license: ModelPackageLicenseV1,
    /// Preprocessing program descriptor digest.
    pub preprocess_program: ContentDigest,
    /// Postprocessing program descriptor digest.
    pub postprocess_program: ContentDigest,
    /// Frozen operator registry requirement pin.
    pub operator_registry: ModelPackageOperatorRegistryV1,
    /// Computation graph commitment and I/O tensor names.
    pub graph: ModelPackageGraphV1,
    /// Content-addressed tensor weight entries (`0..=262144`, unique names).
    pub tensors: Vec<ModelPackageTensorV1>,
    /// Deterministic numeric policy pin.
    pub numeric_policy: ModelPackageNumericPolicyV1,
    /// Hard runtime resource envelope.
    pub resource_envelope: ModelPackageResourceEnvelopeV1,
    /// Output prediction schema identity (`1..=256`).
    pub output_schema: String,
    /// Qualification proof roots and known limitations.
    pub qualification: ModelPackageQualificationV1,
}

impl ModelPackageManifestV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-MODEL-PACKAGE-001`).
    pub const SCHEMA: &'static str = "fss.model_package_manifest.v1";
    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-MODEL-PACKAGE-MANIFEST-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.model_package_manifest.record.v1";

    /// A model package manifest pins immutable model authority/package contents only and NEVER
    /// grants effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Validates every schema pattern, uniqueness constraint, non-latest guard, and bound.
    pub fn validate(&self) -> Result<(), ModelPackageManifestError> {
        if !is_model_id(&self.model_id) {
            return Err(ModelPackageManifestError::MalformedPayload(format!(
                "modelId '{}' fails ^MOD-[A-Z0-9-]+$ (5..={MAX_MODEL_PACKAGE_ID_BYTES} bytes)",
                self.model_id
            )));
        }
        if contains_latest_alias(&self.model_id) {
            return Err(ModelPackageManifestError::LatestAliasForbidden(
                "modelId".to_owned(),
            ));
        }
        check_nonempty_str(
            &self.model_family,
            MAX_MODEL_PACKAGE_256_BYTES,
            "modelFamily",
        )?;
        self.source.validate()?;
        self.license.validate()?;
        self.operator_registry.validate()?;
        self.graph.validate()?;
        if self.tensors.len() > MAX_MODEL_PACKAGE_TENSORS {
            return Err(ModelPackageManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut seen_tensors = BTreeSet::new();
        for t in &self.tensors {
            t.validate()?;
            if !seen_tensors.insert(t.name.as_str()) {
                return Err(ModelPackageManifestError::MalformedPayload(format!(
                    "duplicate tensor name '{}' in tensors",
                    t.name
                )));
            }
        }
        self.numeric_policy.validate()?;
        check_nonempty_str(
            &self.output_schema,
            MAX_MODEL_PACKAGE_256_BYTES,
            "outputSchema",
        )?;
        self.qualification.validate()?;
        Ok(())
    }

    /// Computes the deterministic canonical digest under `SCHEMA-DOMAIN-MODEL-PACKAGE-MANIFEST-001`
    /// (`fss.model_package_manifest.record.v1`), validating all invariants first.
    pub fn manifest_digest(&self) -> Result<ContentDigest, ModelPackageManifestError> {
        self.validate()?;
        Ok(self.canonical_digest(Self::DIGEST_DOMAIN))
    }

    /// Enforces `SCHEMA-MODEL-PACKAGE-001`'s immutable compatibility rule:
    /// "immutable package root; operator/tensor/preprocess/numeric/license identities preserved".
    ///
    /// Two manifests carrying the same `package_root` MUST agree on every bound identity without
    /// silent in-place mutation; any divergence fails closed with `ERR-MODEL-GENERATION-001`.
    pub fn verify_preserved_identity(&self, prior: &Self) -> Result<(), ModelPackageManifestError> {
        self.validate()?;
        prior.validate()?;
        if self.package_root != prior.package_root {
            return Err(ModelPackageManifestError::CompatibilityViolation(format!(
                "packageRoot mismatch: candidate {} != prior {}",
                self.package_root.to_text(),
                prior.package_root.to_text()
            )));
        }
        if self.model_id != prior.model_id || self.model_family != prior.model_family {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "modelId or modelFamily mutated under identical packageRoot".to_owned(),
            ));
        }
        if self.source != prior.source {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "source provenance mutated under identical packageRoot".to_owned(),
            ));
        }
        if self.license != prior.license {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "license identity mutated under identical packageRoot".to_owned(),
            ));
        }
        if self.preprocess_program != prior.preprocess_program
            || self.postprocess_program != prior.postprocess_program
        {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "preprocessProgram or postprocessProgram mutated under identical packageRoot"
                    .to_owned(),
            ));
        }
        if self.operator_registry != prior.operator_registry {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "operatorRegistry identity mutated under identical packageRoot".to_owned(),
            ));
        }
        if self.graph != prior.graph || self.tensors != prior.tensors {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "graph or tensor identities mutated under identical packageRoot".to_owned(),
            ));
        }
        if self.numeric_policy != prior.numeric_policy {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "numericPolicy mutated under identical packageRoot".to_owned(),
            ));
        }
        if self.resource_envelope != prior.resource_envelope
            || self.output_schema != prior.output_schema
            || self.qualification != prior.qualification
        {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "resourceEnvelope, outputSchema, or qualification mutated under identical packageRoot"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates that `self` is an explicit immutable successor revision of `prior` for the same
    /// `model_id` with a strictly distinct `package_root` and an explicitly approved license.
    pub fn verify_successor(&self, prior: &Self) -> Result<(), ModelPackageManifestError> {
        self.validate()?;
        prior.validate()?;
        if self.model_id != prior.model_id {
            return Err(ModelPackageManifestError::CompatibilityViolation(format!(
                "successor modelId '{}' != prior '{}'",
                self.model_id, prior.model_id
            )));
        }
        if self.package_root == prior.package_root {
            return Err(ModelPackageManifestError::CompatibilityViolation(
                "successor must mint a distinct immutable packageRoot".to_owned(),
            ));
        }
        if !self.license.use_approved {
            return Err(ModelPackageManifestError::LicenseNotApproved(
                self.license.spdx_or_identity.clone(),
            ));
        }
        Ok(())
    }

    /// Encodes this manifest into its versioned checksummed `FSSMPM01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ModelPackageManifestError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_MODEL_PACKAGE_WIRE_BYTES {
            return Err(ModelPackageManifestError::Oversized {
                limit: MAX_MODEL_PACKAGE_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| ModelPackageManifestError::Oversized {
                limit: MAX_MODEL_PACKAGE_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&MODEL_PACKAGE_MANIFEST_WIRE_MAGIC);
        out.extend_from_slice(&MODEL_PACKAGE_MANIFEST_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies a `FSSMPM01` binary wire envelope.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, ModelPackageManifestError> {
        if bytes.len() > MAX_MODEL_PACKAGE_WIRE_BYTES {
            return Err(ModelPackageManifestError::Oversized {
                limit: MAX_MODEL_PACKAGE_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(ModelPackageManifestError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != MODEL_PACKAGE_MANIFEST_WIRE_MAGIC {
            return Err(ModelPackageManifestError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != MODEL_PACKAGE_MANIFEST_FORMAT_VERSION {
            return Err(ModelPackageManifestError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(ModelPackageManifestError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(ModelPackageManifestError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(ModelPackageManifestError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(ModelPackageManifestError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let manifest = Self::decode_canonical(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(ModelPackageManifestError::TrailingBytes);
        }
        manifest.validate()?;
        Ok(manifest)
    }

    /// Emits deterministic sorted-key compact JSON strictly conforming to
    /// `schemas/model_package_manifest.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, ModelPackageManifestError> {
        self.validate()?;
        let mut out = String::with_capacity(2048);
        out.push('{');
        push_key(&mut out, "graph");
        write_graph_json(&mut out, &self.graph);
        out.push(',');
        push_key(&mut out, "license");
        write_license_json(&mut out, &self.license);
        out.push(',');
        push_kv_str(&mut out, "modelFamily", &self.model_family);
        out.push(',');
        push_kv_str(&mut out, "modelId", &self.model_id);
        out.push(',');
        push_key(&mut out, "numericPolicy");
        write_numeric_policy_json(&mut out, &self.numeric_policy);
        out.push(',');
        push_key(&mut out, "operatorRegistry");
        write_operator_registry_json(&mut out, &self.operator_registry);
        out.push(',');
        push_kv_str(&mut out, "outputSchema", &self.output_schema);
        out.push(',');
        push_kv_str(&mut out, "packageRoot", &self.package_root.to_text());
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
        push_key(&mut out, "qualification");
        write_qualification_json(&mut out, &self.qualification);
        out.push(',');
        push_key(&mut out, "resourceEnvelope");
        write_resource_envelope_json(&mut out, &self.resource_envelope);
        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);
        out.push(',');
        push_key(&mut out, "source");
        write_source_json(&mut out, &self.source);
        out.push(',');
        push_key(&mut out, "tensors");
        out.push('[');
        for (idx, tensor) in self.tensors.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_tensor_json(&mut out, tensor);
        }
        out.push(']');
        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/model_package_manifest.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, ModelPackageManifestError> {
        let val = json_input::parse(text)
            .map_err(|e| ModelPackageManifestError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/model_package_manifest.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, ModelPackageManifestError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "packageRoot",
            "modelId",
            "modelFamily",
            "source",
            "license",
            "preprocessProgram",
            "postprocessProgram",
            "operatorRegistry",
            "graph",
            "tensors",
            "numericPolicy",
            "resourceEnvelope",
            "outputSchema",
            "qualification",
        ];
        let obj = value.object().ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload(
                "model_package_manifest root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "model_package_manifest")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(ModelPackageManifestError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let package_root = req_digest(obj, "packageRoot")?;
        let model_id = req_str(obj, "modelId")?.to_owned();
        let model_family = req_str(obj, "modelFamily")?.to_owned();
        let source = parse_source_json(obj.get("source").ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload("missing source".to_owned())
        })?)?;
        let license = parse_license_json(obj.get("license").ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload("missing license".to_owned())
        })?)?;
        let preprocess_program = req_digest(obj, "preprocessProgram")?;
        let postprocess_program = req_digest(obj, "postprocessProgram")?;
        let operator_registry =
            parse_operator_registry_json(obj.get("operatorRegistry").ok_or_else(|| {
                ModelPackageManifestError::MalformedPayload("missing operatorRegistry".to_owned())
            })?)?;
        let graph = parse_graph_json(obj.get("graph").ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload("missing graph".to_owned())
        })?)?;
        let tensors_arr = req_array(obj, "tensors")?;
        if tensors_arr.len() > MAX_MODEL_PACKAGE_TENSORS {
            return Err(ModelPackageManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut tensors = Vec::with_capacity(tensors_arr.len());
        for (idx, item) in tensors_arr.iter().enumerate() {
            tensors.push(parse_tensor_json(item, idx)?);
        }
        let numeric_policy =
            parse_numeric_policy_json(obj.get("numericPolicy").ok_or_else(|| {
                ModelPackageManifestError::MalformedPayload("missing numericPolicy".to_owned())
            })?)?;
        let resource_envelope =
            parse_resource_envelope_json(obj.get("resourceEnvelope").ok_or_else(|| {
                ModelPackageManifestError::MalformedPayload("missing resourceEnvelope".to_owned())
            })?)?;
        let output_schema = req_str(obj, "outputSchema")?.to_owned();
        let qualification =
            parse_qualification_json(obj.get("qualification").ok_or_else(|| {
                ModelPackageManifestError::MalformedPayload("missing qualification".to_owned())
            })?)?;

        let manifest = Self {
            package_root,
            model_id,
            model_family,
            source,
            license,
            preprocess_program,
            postprocess_program,
            operator_registry,
            graph,
            tensors,
            numeric_policy,
            resource_envelope,
            output_schema,
            qualification,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

impl CanonicalEncode for ModelPackageManifestV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        self.package_root.encode_canonical(encoder);
        encoder.text(&self.model_id);
        encoder.text(&self.model_family);
        self.source.encode_canonical(encoder);
        self.license.encode_canonical(encoder);
        self.preprocess_program.encode_canonical(encoder);
        self.postprocess_program.encode_canonical(encoder);
        self.operator_registry.encode_canonical(encoder);
        self.graph.encode_canonical(encoder);
        encoder.u64(self.tensors.len() as u64);
        for t in &self.tensors {
            t.encode_canonical(encoder);
        }
        self.numeric_policy.encode_canonical(encoder);
        self.resource_envelope.encode_canonical(encoder);
        encoder.text(&self.output_schema);
        self.qualification.encode_canonical(encoder);
    }
}

impl CanonicalDecode for ModelPackageManifestV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(ContractError::InvalidIdentifier);
        }
        let package_root = ContentDigest::decode_canonical(decoder)?;
        let model_id_str = decoder.text()?;
        if !is_model_id(model_id_str) {
            return Err(ContractError::InvalidIdentifier);
        }
        let model_id = model_id_str.to_owned();
        let family_str = decoder.text()?;
        if family_str.trim().is_empty() || family_str.len() > MAX_MODEL_PACKAGE_256_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let model_family = family_str.to_owned();
        let source = ModelPackageSourceV1::decode_canonical(decoder)?;
        let license = ModelPackageLicenseV1::decode_canonical(decoder)?;
        let preprocess_program = ContentDigest::decode_canonical(decoder)?;
        let postprocess_program = ContentDigest::decode_canonical(decoder)?;
        let operator_registry = ModelPackageOperatorRegistryV1::decode_canonical(decoder)?;
        let graph = ModelPackageGraphV1::decode_canonical(decoder)?;
        let tensor_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        if tensor_count > MAX_MODEL_PACKAGE_TENSORS
            || tensor_count.saturating_mul(48) > decoder.remaining()
        {
            return Err(ContractError::CountBoundExceeded);
        }
        let mut tensors = Vec::with_capacity(tensor_count);
        for _ in 0..tensor_count {
            tensors.push(ModelPackageTensorV1::decode_canonical(decoder)?);
        }
        let numeric_policy = ModelPackageNumericPolicyV1::decode_canonical(decoder)?;
        let resource_envelope = ModelPackageResourceEnvelopeV1::decode_canonical(decoder)?;
        let out_schema_str = decoder.text()?;
        if out_schema_str.trim().is_empty() || out_schema_str.len() > MAX_MODEL_PACKAGE_256_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        let output_schema = out_schema_str.to_owned();
        let qualification = ModelPackageQualificationV1::decode_canonical(decoder)?;
        let manifest = Self {
            package_root,
            model_id,
            model_family,
            source,
            license,
            preprocess_program,
            postprocess_program,
            operator_registry,
            graph,
            tensors,
            numeric_policy,
            resource_envelope,
            output_schema,
            qualification,
        };
        manifest
            .validate()
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(manifest)
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(ModelPackageManifestV1::SCHEMA.as_bytes());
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

fn is_model_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("MOD-") else {
        return false;
    };
    !rest.is_empty()
        && s.len() <= MAX_MODEL_PACKAGE_ID_BYTES
        && rest
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

fn is_operator_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("OP-") else {
        return false;
    };
    !rest.is_empty()
        && s.len() <= MAX_MODEL_PACKAGE_128_BYTES
        && rest
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

fn contains_latest_alias(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower == "latest"
        || lower
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|seg| seg == "latest")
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
) -> Result<(), ModelPackageManifestError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(ModelPackageManifestError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden characters"
        )));
    }
    Ok(())
}

fn validate_unique_names(names: &[String], field: &str) -> Result<(), ModelPackageManifestError> {
    if names.len() > MAX_MODEL_PACKAGE_IO_NAMES {
        return Err(ModelPackageManifestError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut seen = BTreeSet::new();
    for (idx, name) in names.iter().enumerate() {
        check_nonempty_str(
            name,
            MAX_MODEL_PACKAGE_256_BYTES,
            &format!("{field}[{idx}]"),
        )?;
        if !seen.insert(name.as_str()) {
            return Err(ModelPackageManifestError::MalformedPayload(format!(
                "duplicate name '{name}' in {field}"
            )));
        }
    }
    Ok(())
}

fn decode_bounded_names(decoder: &mut CanonicalDecoder<'_>) -> Result<Vec<String>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
    if count > MAX_MODEL_PACKAGE_IO_NAMES || count.saturating_mul(4) > decoder.remaining() {
        return Err(ContractError::CountBoundExceeded);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let s = decoder.text()?;
        if s.trim().is_empty() || s.len() > MAX_MODEL_PACKAGE_256_BYTES {
            return Err(ContractError::InvalidIdentifier);
        }
        out.push(s.to_owned());
    }
    Ok(out)
}

fn write_source_json(out: &mut String, src: &ModelPackageSourceV1) {
    out.push('{');
    push_key(out, "artifactDigests");
    out.push('[');
    for (idx, d) in src.artifact_digests.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_escaped_str(out, &d.to_text());
    }
    out.push(']');
    out.push(',');
    push_kv_str(out, "identity", &src.identity);
    out.push(',');
    push_opt_str(out, "upstreamRevision", src.upstream_revision.as_deref());
    out.push('}');
}

fn write_license_json(out: &mut String, lic: &ModelPackageLicenseV1) {
    out.push('{');
    push_key(out, "restrictions");
    write_str_slice(out, &lic.restrictions);
    out.push(',');
    push_kv_str(out, "spdxOrIdentity", &lic.spdx_or_identity);
    out.push(',');
    push_key(out, "textDigest");
    match lic.text_digest {
        Some(d) => push_escaped_str(out, &d.to_text()),
        None => out.push_str("null"),
    }
    out.push(',');
    push_key(out, "useApproved");
    out.push_str(if lic.use_approved { "true" } else { "false" });
    out.push('}');
}

fn write_operator_registry_json(out: &mut String, reg: &ModelPackageOperatorRegistryV1) {
    out.push('{');
    push_kv_str(out, "generation", &reg.generation.to_text());
    out.push(',');
    push_key(out, "requiredOperators");
    write_str_slice(out, &reg.required_operators);
    out.push('}');
}

fn write_graph_json(out: &mut String, graph: &ModelPackageGraphV1) {
    out.push('{');
    push_kv_str(out, "graphDigest", &graph.graph_digest.to_text());
    out.push(',');
    push_key(out, "inputNames");
    write_str_slice(out, &graph.input_names);
    out.push(',');
    push_key(out, "outputNames");
    write_str_slice(out, &graph.output_names);
    out.push('}');
}

fn write_tensor_json(out: &mut String, t: &ModelPackageTensorV1) {
    out.push('{');
    push_key(out, "byteLength");
    let _ = write!(out, "{}", t.byte_length);
    out.push(',');
    push_kv_str(out, "digest", &t.digest.to_text());
    out.push(',');
    push_kv_str(out, "dtype", t.dtype.as_str());
    out.push(',');
    push_kv_str(out, "layout", &t.layout);
    out.push(',');
    push_kv_str(out, "name", &t.name);
    out.push(',');
    push_key(out, "quantization");
    match &t.quantization {
        None => out.push_str("null"),
        Some(qmap) => {
            out.push('{');
            for (idx, (k, v)) in qmap.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                push_key(out, k);
                write_quant_param_json(out, v);
            }
            out.push('}');
        }
    }
    out.push(',');
    push_key(out, "shape");
    out.push('[');
    for (idx, dim) in t.shape.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{dim}");
    }
    out.push(']');
    out.push('}');
}

fn write_quant_param_json(out: &mut String, v: &ModelQuantizationParamV1) {
    match v {
        ModelQuantizationParamV1::Null => out.push_str("null"),
        ModelQuantizationParamV1::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        ModelQuantizationParamV1::Integer(i) => {
            let _ = write!(out, "{i}");
        }
        ModelQuantizationParamV1::Float(f) => {
            let norm = if *f == 0.0 { 0.0 } else { *f };
            let rendered = norm.to_string();
            out.push_str(&rendered);
            if !rendered.contains(['.', 'e', 'E']) {
                out.push_str(".0");
            }
        }
        ModelQuantizationParamV1::Text(s) => push_escaped_str(out, s),
    }
}

fn write_numeric_policy_json(out: &mut String, p: &ModelPackageNumericPolicyV1) {
    out.push('{');
    push_kv_str(out, "nan", &p.nan);
    out.push(',');
    push_kv_str(out, "overflow", &p.overflow);
    out.push(',');
    push_key(out, "quantizationGeneration");
    match p.quantization_generation {
        Some(d) => push_escaped_str(out, &d.to_text()),
        None => out.push_str("null"),
    }
    out.push(',');
    push_kv_str(out, "reductionOrder", &p.reduction_order);
    out.push(',');
    push_kv_str(out, "rounding", &p.rounding);
    out.push('}');
}

fn write_resource_envelope_json(out: &mut String, env: &ModelPackageResourceEnvelopeV1) {
    let _ = write!(
        out,
        "{{\"maxInputBytes\":{},\"maxOutputBytes\":{},\"maxPeakBytes\":{},\"maxWallNs\":{},\"maxWorkUnits\":{}}}",
        env.max_input_bytes,
        env.max_output_bytes,
        env.max_peak_bytes,
        env.max_wall_ns,
        env.max_work_units,
    );
}

fn write_qualification_json(out: &mut String, q: &ModelPackageQualificationV1) {
    out.push('{');
    push_key(out, "knownLimitations");
    write_str_slice(out, &q.known_limitations);
    out.push(',');
    push_kv_str(
        out,
        "operatorCoverageRoot",
        &q.operator_coverage_root.to_text(),
    );
    out.push(',');
    push_kv_str(out, "qualityReceiptRoot", &q.quality_receipt_root.to_text());
    out.push(',');
    push_kv_str(
        out,
        "referenceVectorRoot",
        &q.reference_vector_root.to_text(),
    );
    out.push('}');
}

fn parse_source_json(val: &Value) -> Result<ModelPackageSourceV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &["identity", "artifactDigests", "upstreamRevision"];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload("source must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "source")?;
    let identity = req_str(obj, "identity")?.to_owned();
    let arr = req_array(obj, "artifactDigests")?;
    if arr.is_empty() || arr.len() > MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS {
        return Err(ModelPackageManifestError::MalformedPayload(format!(
            "source.artifactDigests must have 1..={MAX_MODEL_PACKAGE_ARTIFACT_DIGESTS} items"
        )));
    }
    let mut artifact_digests = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload(format!(
                "source.artifactDigests[{idx}] must be string"
            ))
        })?;
        artifact_digests.push(parse_digest(s, &format!("source.artifactDigests[{idx}]"))?);
    }
    let upstream_revision = opt_nullable_str(obj, "upstreamRevision")?;
    let src = ModelPackageSourceV1 {
        identity,
        artifact_digests,
        upstream_revision,
    };
    src.validate()?;
    Ok(src)
}

fn parse_license_json(val: &Value) -> Result<ModelPackageLicenseV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &[
        "spdxOrIdentity",
        "textDigest",
        "useApproved",
        "restrictions",
    ];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload("license must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "license")?;
    let spdx_or_identity = req_str(obj, "spdxOrIdentity")?.to_owned();
    let text_digest = opt_nullable_digest(obj, "textDigest")?;
    let use_approved = obj
        .get("useApproved")
        .and_then(Value::boolean)
        .ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload(
                "license.useApproved must be boolean".to_owned(),
            )
        })?;
    let restrictions = match obj.get("restrictions") {
        None => Vec::new(),
        Some(v) => {
            let arr = v.array().ok_or_else(|| {
                ModelPackageManifestError::MalformedPayload(
                    "license.restrictions must be array".to_owned(),
                )
            })?;
            if arr.len() > MAX_MODEL_PACKAGE_RESTRICTIONS {
                return Err(ModelPackageManifestError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.text().ok_or_else(|| {
                    ModelPackageManifestError::MalformedPayload(format!(
                        "license.restrictions[{idx}] must be string"
                    ))
                })?;
                out.push(s.to_owned());
            }
            out
        }
    };
    let lic = ModelPackageLicenseV1 {
        spdx_or_identity,
        text_digest,
        use_approved,
        restrictions,
    };
    lic.validate()?;
    Ok(lic)
}

fn parse_operator_registry_json(
    val: &Value,
) -> Result<ModelPackageOperatorRegistryV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &["generation", "requiredOperators"];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload(
            "operatorRegistry must be JSON object".to_owned(),
        )
    })?;
    reject_unknown_keys(obj, ALLOWED, "operatorRegistry")?;
    let generation = req_digest(obj, "generation")?;
    let arr = req_array(obj, "requiredOperators")?;
    if arr.len() > MAX_MODEL_PACKAGE_OPERATORS {
        return Err(ModelPackageManifestError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut required_operators = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload(format!(
                "operatorRegistry.requiredOperators[{idx}] must be string"
            ))
        })?;
        required_operators.push(s.to_owned());
    }
    let reg = ModelPackageOperatorRegistryV1 {
        generation,
        required_operators,
    };
    reg.validate()?;
    Ok(reg)
}

fn parse_graph_json(val: &Value) -> Result<ModelPackageGraphV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &["graphDigest", "inputNames", "outputNames"];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload("graph must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "graph")?;
    let graph_digest = req_digest(obj, "graphDigest")?;
    let input_names = req_str_array(obj, "inputNames", MAX_MODEL_PACKAGE_IO_NAMES)?;
    let output_names = req_str_array(obj, "outputNames", MAX_MODEL_PACKAGE_IO_NAMES)?;
    let graph = ModelPackageGraphV1 {
        graph_digest,
        input_names,
        output_names,
    };
    graph.validate()?;
    Ok(graph)
}

fn parse_tensor_json(
    val: &Value,
    idx: usize,
) -> Result<ModelPackageTensorV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &[
        "name",
        "digest",
        "dtype",
        "shape",
        "layout",
        "byteLength",
        "quantization",
    ];
    let ctx = format!("tensors[{idx}]");
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let name = req_str(obj, "name")?.to_owned();
    let digest = req_digest(obj, "digest")?;
    let dtype_str = req_str(obj, "dtype")?;
    let dtype = ModelTensorDtypeV1::parse(dtype_str).ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload(format!("{ctx}.dtype '{dtype_str}' invalid"))
    })?;
    let shape_arr = req_array(obj, "shape")?;
    if shape_arr.len() > MAX_MODEL_PACKAGE_TENSOR_RANK {
        return Err(ModelPackageManifestError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut shape = Vec::with_capacity(shape_arr.len());
    for (sidx, item) in shape_arr.iter().enumerate() {
        shape.push(parse_json_u64(item, &format!("{ctx}.shape[{sidx}]"))?);
    }
    let layout = req_str(obj, "layout")?.to_owned();
    let byte_length = req_u64(obj, "byteLength", &ctx)?;
    let quantization = match obj.get("quantization") {
        None | Some(Value::Null) => None,
        Some(Value::Object(qobj)) => {
            if qobj.len() > MAX_MODEL_PACKAGE_QUANT_KEYS {
                return Err(ModelPackageManifestError::Contract(
                    ContractError::CountBoundExceeded,
                ));
            }
            let mut qmap = BTreeMap::new();
            for (k, qv) in qobj {
                let param = match qv {
                    Value::Null => ModelQuantizationParamV1::Null,
                    Value::Bool(b) => ModelQuantizationParamV1::Bool(*b),
                    Value::Text(s) => ModelQuantizationParamV1::Text(s.clone()),
                    Value::Number(raw) => {
                        if !raw.contains(['.', 'e', 'E'])
                            && let Ok(i) = raw.parse::<i64>()
                        {
                            ModelQuantizationParamV1::Integer(i)
                        } else {
                            let f = raw.parse::<f64>().map_err(|_| {
                                ModelPackageManifestError::MalformedPayload(format!(
                                    "{ctx}.quantization['{k}'] invalid number"
                                ))
                            })?;
                            if !f.is_finite() {
                                return Err(ModelPackageManifestError::MalformedPayload(format!(
                                    "{ctx}.quantization['{k}'] must be finite"
                                )));
                            }
                            ModelQuantizationParamV1::Float(if f == 0.0 { 0.0 } else { f })
                        }
                    }
                    _ => {
                        return Err(ModelPackageManifestError::MalformedPayload(format!(
                            "{ctx}.quantization['{k}'] must be scalar JSON value"
                        )));
                    }
                };
                qmap.insert(k.clone(), param);
            }
            Some(qmap)
        }
        Some(_) => {
            return Err(ModelPackageManifestError::MalformedPayload(format!(
                "{ctx}.quantization must be JSON object or null"
            )));
        }
    };
    let tensor = ModelPackageTensorV1 {
        name,
        digest,
        dtype,
        shape,
        layout,
        byte_length,
        quantization,
    };
    tensor.validate()?;
    Ok(tensor)
}

fn parse_numeric_policy_json(
    val: &Value,
) -> Result<ModelPackageNumericPolicyV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &[
        "rounding",
        "overflow",
        "nan",
        "reductionOrder",
        "quantizationGeneration",
    ];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload("numericPolicy must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "numericPolicy")?;
    let policy = ModelPackageNumericPolicyV1 {
        rounding: req_str(obj, "rounding")?.to_owned(),
        overflow: req_str(obj, "overflow")?.to_owned(),
        nan: req_str(obj, "nan")?.to_owned(),
        reduction_order: req_str(obj, "reductionOrder")?.to_owned(),
        quantization_generation: opt_nullable_digest(obj, "quantizationGeneration")?,
    };
    policy.validate()?;
    Ok(policy)
}

fn parse_resource_envelope_json(
    val: &Value,
) -> Result<ModelPackageResourceEnvelopeV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &[
        "maxInputBytes",
        "maxOutputBytes",
        "maxPeakBytes",
        "maxWorkUnits",
        "maxWallNs",
    ];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload(
            "resourceEnvelope must be JSON object".to_owned(),
        )
    })?;
    reject_unknown_keys(obj, ALLOWED, "resourceEnvelope")?;
    Ok(ModelPackageResourceEnvelopeV1 {
        max_input_bytes: req_u64(obj, "maxInputBytes", "resourceEnvelope")?,
        max_output_bytes: req_u64(obj, "maxOutputBytes", "resourceEnvelope")?,
        max_peak_bytes: req_u64(obj, "maxPeakBytes", "resourceEnvelope")?,
        max_work_units: req_u64(obj, "maxWorkUnits", "resourceEnvelope")?,
        max_wall_ns: req_u64(obj, "maxWallNs", "resourceEnvelope")?,
    })
}

fn parse_qualification_json(
    val: &Value,
) -> Result<ModelPackageQualificationV1, ModelPackageManifestError> {
    const ALLOWED: &[&str] = &[
        "referenceVectorRoot",
        "operatorCoverageRoot",
        "qualityReceiptRoot",
        "knownLimitations",
    ];
    let obj = val.object().ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload("qualification must be JSON object".to_owned())
    })?;
    reject_unknown_keys(obj, ALLOWED, "qualification")?;
    let qual = ModelPackageQualificationV1 {
        reference_vector_root: req_digest(obj, "referenceVectorRoot")?,
        operator_coverage_root: req_digest(obj, "operatorCoverageRoot")?,
        quality_receipt_root: req_digest(obj, "qualityReceiptRoot")?,
        known_limitations: req_str_array(obj, "knownLimitations", MAX_MODEL_PACKAGE_LIMITATIONS)?,
    };
    qual.validate()?;
    Ok(qual)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), ModelPackageManifestError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ModelPackageManifestError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, ModelPackageManifestError> {
    obj.get(key)
        .ok_or_else(|| ModelPackageManifestError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| ModelPackageManifestError::MalformedPayload(format!("{key} must be string")))
}

fn req_array<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a [Value], ModelPackageManifestError> {
    obj.get(key)
        .ok_or_else(|| ModelPackageManifestError::MalformedPayload(format!("missing {key}")))?
        .array()
        .ok_or_else(|| ModelPackageManifestError::MalformedPayload(format!("{key} must be array")))
}

fn req_str_array(
    obj: &BTreeMap<String, Value>,
    key: &str,
    limit: usize,
) -> Result<Vec<String>, ModelPackageManifestError> {
    let arr = req_array(obj, key)?;
    if arr.len() > limit {
        return Err(ModelPackageManifestError::Contract(
            ContractError::CountBoundExceeded,
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.text().ok_or_else(|| {
            ModelPackageManifestError::MalformedPayload(format!("{key}[{idx}] must be string"))
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_digest(raw: &str, field: &str) -> Result<ContentDigest, ModelPackageManifestError> {
    ContentDigest::parse(raw).map_err(|_| {
        ModelPackageManifestError::MalformedPayload(format!(
            "{field} must be a canonical sha256/blake3:<64 lower-hex> digest"
        ))
    })
}

fn req_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<ContentDigest, ModelPackageManifestError> {
    parse_digest(req_str(obj, key)?, key)
}

fn opt_nullable_str(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<String>, ModelPackageManifestError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        Some(_) => Err(ModelPackageManifestError::MalformedPayload(format!(
            "{key} must be string or null"
        ))),
    }
}

fn opt_nullable_digest(
    obj: &BTreeMap<String, Value>,
    key: &str,
) -> Result<Option<ContentDigest>, ModelPackageManifestError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(parse_digest(s, key)?)),
        Some(_) => Err(ModelPackageManifestError::MalformedPayload(format!(
            "{key} must be digest string or null"
        ))),
    }
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, ModelPackageManifestError> {
    let val = obj.get(key).ok_or_else(|| {
        ModelPackageManifestError::MalformedPayload(format!("missing {ctx}.{key}"))
    })?;
    parse_json_u64(val, &format!("{ctx}.{key}"))
}

fn parse_json_u64(val: &Value, field: &str) -> Result<u64, ModelPackageManifestError> {
    match val {
        Value::Number(raw) => raw.parse::<u64>().map_err(|_| {
            ModelPackageManifestError::MalformedPayload(format!("{field} must be unsigned integer"))
        }),
        _ => Err(ModelPackageManifestError::MalformedPayload(format!(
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
