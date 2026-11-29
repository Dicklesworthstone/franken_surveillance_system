#![forbid(unsafe_code)]
//! First-party pure-Rust, zero-Serde canonical contract, versioned checksummed binary wire
//! envelope (`FSSTMF01`), strict sorted-key JSON codec, self-binding `closureDigest` verifier,
//! root-last ordering enforcer, and immutable-identity compatibility verifier for
//! `SCHEMA-TRANSFER-MANIFEST-001` (`fss.transfer_manifest.v1`).
//!
//! Semantic plane: `"authority"` (`authority/transfer`). An ATP transfer manifest declares an
//! immutable object-graph closure, child lengths, roles, chunking/repair/encryption contexts, and
//! optional source [`EvidenceAnchorRecordV1`] only; declaring or transferring bytes NEVER grants
//! retention, indexing, activation, or effect authority (`grants_effect_authority() == false`).
//!
//! Compatibility rule (`registries/SCHEMAS.md`, `SCHEMA-TRANSFER-MANIFEST-001`):
//! "root-last; object and closure identities immutable".

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Write as _};

use crate::canonical::{CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder};
use crate::contract::{ContractError, RecoveryClass};
use crate::decision_card_v1::{DecisionCardError, EvidenceAnchorRecordV1};
use crate::digest::{ContentDigest, Sha256Hasher};
use crate::json_input::{self, Value};

/// Magic 8-byte header for canonical `TransferManifestV1` binary wire envelopes.
pub const TRANSFER_MANIFEST_WIRE_MAGIC: [u8; 8] = *b"FSSTMF01";
/// Current format version for `TransferManifestV1` binary wire envelopes.
pub const TRANSFER_MANIFEST_FORMAT_VERSION: u32 = 1;
/// Hard upper bound on serialized `TransferManifestV1` binary wire bytes (4 MiB).
pub const MAX_TRANSFER_MANIFEST_WIRE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum byte length of `rootId`, `manifestId`, `closureDigest`, `objectClass`, `chunkingPolicy`,
/// `repairPolicy`, `encryptionContext`, `children[*].id`, `children[*].role`, and
/// `children[*].repairGroup` (`schemas/transfer_manifest.v1.json`).
pub const MAX_TRANSFER_MANIFEST_STR_BYTES: usize = 256;
/// Minimum byte length of pattern-constrained IDs (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
pub const MIN_TRANSFER_MANIFEST_ID_BYTES: usize = 8;
/// Schema maximum child entries in `children` (`schemas/transfer_manifest.v1.json#/properties/children/maxItems`).
pub const MAX_TRANSFER_MANIFEST_CHILDREN: usize = 1_000_000;

/// Typed error returned by `TransferManifestV1` validation, wire/JSON codecs, root-last ordering
/// checks, and immutable-identity compatibility verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransferManifestError {
    /// Binary wire header magic did not match `FSSTMF01`.
    BadMagic([u8; 8]),
    /// Binary wire format version is unsupported.
    UnsupportedVersion(u32),
    /// Binary wire envelope was truncated before header, payload, or trailing checksum.
    Truncated,
    /// Trailing unconsumed bytes followed the declared payload.
    TrailingBytes,
    /// Wire envelope exceeded `MAX_TRANSFER_MANIFEST_WIRE_BYTES`.
    Oversized {
        /// Maximum permitted byte length.
        limit: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Trailing domain-separated SHA-256 wire checksum verification failed.
    ChecksumMismatch,
    /// JSON or embedded `sourceAnchor` `schema` field did not match the expected registered schema.
    SchemaMismatch {
        /// Expected canonical schema identity.
        expected: &'static str,
        /// Observed schema string.
        observed: String,
    },
    /// Self-binding `closureDigest` did not match recomputed canonical closure digest.
    ClosureDigestMismatch {
        /// Canonical recomputed closure digest (`sha256:...`).
        expected: String,
        /// Observed `closureDigest` carried by the manifest.
        observed: String,
    },
    /// Root-last or closure accounting invariant violated (self-reference cycle, child byte sum
    /// mismatch/overflow, or root published before all children).
    RootLastViolation(String),
    /// Structural JSON, pattern, uniqueness, or field bound violation.
    MalformedPayload(String),
    /// Immutable object/closure identity drifted across replay or transfer re-use.
    CompatibilityViolation(String),
    /// Underlying canonical/contract codec error.
    Contract(ContractError),
}

impl TransferManifestError {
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
            Self::ChecksumMismatch | Self::ClosureDigestMismatch { .. } => {
                "ERR-NEG-CHECKSUM-MISMATCH-001"
            }
            Self::RootLastViolation(_) => "ERR-PUBLICATION-PARTIAL-001",
            Self::MalformedPayload(_) | Self::CompatibilityViolation(_) | Self::Contract(_) => {
                "ERR-ARCHIVE-VERIFY-001"
            }
        }
    }

    /// Typed recovery classification for callers handling transfer manifest failures.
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
            | Self::ClosureDigestMismatch { .. }
            | Self::RootLastViolation(_)
            | Self::MalformedPayload(_)
            | Self::Contract(_) => RecoveryClass::OperatorActionRequired,
        }
    }
}

impl fmt::Display for TransferManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic(m) => write!(f, "invalid transfer manifest wire magic: {m:?}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported transfer manifest wire version: {v}")
            }
            Self::Truncated => write!(f, "truncated transfer manifest wire envelope"),
            Self::TrailingBytes => write!(f, "trailing bytes in transfer manifest wire envelope"),
            Self::Oversized { limit, actual } => {
                write!(f, "transfer manifest wire {actual} exceeds {limit}")
            }
            Self::ChecksumMismatch => write!(f, "transfer manifest wire checksum mismatch"),
            Self::SchemaMismatch { expected, observed } => write!(
                f,
                "transfer manifest schema mismatch: expected {expected}, observed {observed}"
            ),
            Self::ClosureDigestMismatch { expected, observed } => write!(
                f,
                "transfer manifest closureDigest mismatch: expected {expected}, observed {observed}"
            ),
            Self::RootLastViolation(msg) => {
                write!(f, "transfer manifest root-last violation: {msg}")
            }
            Self::MalformedPayload(msg) => write!(f, "malformed transfer manifest: {msg}"),
            Self::CompatibilityViolation(msg) => {
                write!(f, "transfer manifest compatibility violation: {msg}")
            }
            Self::Contract(err) => write!(f, "contract error: {err}"),
        }
    }
}

impl Error for TransferManifestError {}

impl From<ContractError> for TransferManifestError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// One declared child object entry inside [`TransferManifestV1`]
/// (`schemas/transfer_manifest.v1.json#/properties/children/items`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferManifestChildV1 {
    /// Immutable child object identifier (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub id: String,
    /// Exact canonical byte length of the child object (`>= 0`).
    pub length: u64,
    /// Typed child role (`1..=256`, e.g. `"child"`, `"metadata"`, `"media_chunk"`).
    pub role: String,
    /// Optional erasure/repair group label (`1..=256` or `None`).
    pub repair_group: Option<String>,
}

impl TransferManifestChildV1 {
    /// Validates child ID pattern, role bounds, and optional repair group bounds.
    pub fn validate(&self, idx: usize) -> Result<(), TransferManifestError> {
        check_pattern_id(&self.id, &format!("children[{idx}].id"))?;
        check_nonempty_str(
            &self.role,
            MAX_TRANSFER_MANIFEST_STR_BYTES,
            &format!("children[{idx}].role"),
        )?;
        if let Some(rg) = &self.repair_group {
            check_nonempty_str(
                rg,
                MAX_TRANSFER_MANIFEST_STR_BYTES,
                &format!("children[{idx}].repairGroup"),
            )?;
        }
        Ok(())
    }
}

impl CanonicalEncode for TransferManifestChildV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(&self.id);
        encoder.u64(self.length);
        encoder.text(&self.role);
        encode_opt_text(encoder, self.repair_group.as_deref());
    }
}

impl CanonicalDecode for TransferManifestChildV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let id = decode_pattern_id(decoder)?;
        let length = decoder.u64()?;
        let role = decode_bounded_str(decoder, MAX_TRANSFER_MANIFEST_STR_BYTES)?;
        let repair_group = decode_opt_bounded_str(decoder, MAX_TRANSFER_MANIFEST_STR_BYTES)?;
        let child = Self {
            id,
            length,
            role,
            repair_group,
        };
        child
            .validate(0)
            .map_err(|_| ContractError::InvalidIdentifier)?;
        Ok(child)
    }
}

/// Canonical machine contract owning `SCHEMA-TRANSFER-MANIFEST-001` (`fss.transfer_manifest.v1`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferManifestV1 {
    /// Immutable root object identifier (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub root_id: String,
    /// Immutable manifest identifier (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub manifest_id: String,
    /// Semantic object family / class (`1..=256`).
    pub object_class: String,
    /// Ordered unique child objects forming the root-last transfer closure (`0..=1_000_000`).
    pub children: Vec<TransferManifestChildV1>,
    /// Exact total byte length across all declared `children` (`== sum(children[*].length)`).
    pub total_bytes: u64,
    /// Named chunking policy descriptor (`1..=256`).
    pub chunking_policy: String,
    /// Named repair / erasure coding policy descriptor (`1..=256`).
    pub repair_policy: String,
    /// Named encryption context descriptor (`1..=256`).
    pub encryption_context: String,
    /// Optional source authoritative [`EvidenceAnchorRecordV1`] (`fss.evidence_anchor.v1`).
    pub source_anchor: Option<EvidenceAnchorRecordV1>,
    /// Self-binding closure digest (`^[a-z0-9][a-z0-9:+._-]{7,255}$`).
    pub closure_digest: String,
}

impl TransferManifestV1 {
    /// Registered schema identity (`registries/SCHEMAS.md`, `SCHEMA-TRANSFER-MANIFEST-001`).
    pub const SCHEMA: &'static str = "fss.transfer_manifest.v1";
    /// Registered canonical digest domain (`registries/DIGEST_DOMAINS.md`,
    /// `SCHEMA-DOMAIN-TRANSFER-MANIFEST-001`).
    pub const DIGEST_DOMAIN: &'static str = "fss.transfer_manifest.record.v1";

    /// Declaring or transferring an immutable object-graph manifest NEVER grants retention,
    /// indexing, activation, or effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }

    /// Computes the deterministic canonical SHA-256 closure digest over all body fields (excluding
    /// `closure_digest` itself) under `SCHEMA-DOMAIN-TRANSFER-MANIFEST-001` with disjoint
    /// `"closure"` sub-domain framing.
    pub fn compute_closure_digest(&self) -> Result<ContentDigest, TransferManifestError> {
        self.validate_body()?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.canonical.v1");
        encoder.text(Self::DIGEST_DOMAIN);
        encoder.text("closure");
        self.encode_body_canonical(&mut encoder);
        Ok(ContentDigest::sha256(&encoder.finish()))
    }

    /// Seals `self.closure_digest` with the canonical SHA-256 closure digest of the manifest body
    /// and validates every invariant.
    pub fn sealed_closure(mut self) -> Result<Self, TransferManifestError> {
        let digest = self.compute_closure_digest()?;
        self.closure_digest = digest.to_text();
        self.validate()?;
        Ok(self)
    }

    /// Validates all schema invariants AND verifies that `self.closure_digest` matches the
    /// recomputed canonical closure digest under `SCHEMA-DOMAIN-TRANSFER-MANIFEST-001`.
    pub fn verify_closure_digest(&self) -> Result<(), TransferManifestError> {
        self.validate()?;
        let expected = self.compute_closure_digest()?.to_text();
        if self.closure_digest != expected {
            return Err(TransferManifestError::ClosureDigestMismatch {
                expected,
                observed: self.closure_digest.clone(),
            });
        }
        Ok(())
    }

    /// Computes the deterministic canonical SHA-256 digest of the complete manifest (including
    /// `closure_digest`) under `SCHEMA-DOMAIN-TRANSFER-MANIFEST-001`.
    pub fn manifest_digest(&self) -> Result<ContentDigest, TransferManifestError> {
        self.validate()?;
        Ok(self.canonical_digest(Self::DIGEST_DOMAIN))
    }

    /// Validates every body field bound, uniqueness, root-last acyclicity, exact `totalBytes`
    /// accounting, and embedded `sourceAnchor` contract (without requiring `closure_digest` to be
    /// populated yet).
    pub fn validate_body(&self) -> Result<(), TransferManifestError> {
        check_pattern_id(&self.root_id, "rootId")?;
        check_pattern_id(&self.manifest_id, "manifestId")?;
        check_nonempty_str(
            &self.object_class,
            MAX_TRANSFER_MANIFEST_STR_BYTES,
            "objectClass",
        )?;
        check_nonempty_str(
            &self.chunking_policy,
            MAX_TRANSFER_MANIFEST_STR_BYTES,
            "chunkingPolicy",
        )?;
        check_nonempty_str(
            &self.repair_policy,
            MAX_TRANSFER_MANIFEST_STR_BYTES,
            "repairPolicy",
        )?;
        check_nonempty_str(
            &self.encryption_context,
            MAX_TRANSFER_MANIFEST_STR_BYTES,
            "encryptionContext",
        )?;

        if self.children.len() > MAX_TRANSFER_MANIFEST_CHILDREN {
            return Err(TransferManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }

        let mut seen = BTreeSet::new();
        let mut sum_bytes: u64 = 0;
        for (idx, child) in self.children.iter().enumerate() {
            child.validate(idx)?;
            if child.id == self.root_id || child.id == self.manifest_id {
                return Err(TransferManifestError::RootLastViolation(format!(
                    "children[{idx}].id '{}' cannot reference rootId or manifestId (root-last acyclicity)",
                    child.id
                )));
            }
            if !seen.insert(child.id.as_str()) {
                return Err(TransferManifestError::MalformedPayload(format!(
                    "duplicate child id '{}' in children",
                    child.id
                )));
            }
            sum_bytes = sum_bytes.checked_add(child.length).ok_or_else(|| {
                TransferManifestError::RootLastViolation(
                    "sum of children[*].length overflows u64".to_owned(),
                )
            })?;
        }

        if sum_bytes != self.total_bytes {
            return Err(TransferManifestError::RootLastViolation(format!(
                "totalBytes ({}) != sum of children[*].length ({sum_bytes})",
                self.total_bytes
            )));
        }

        if let Some(anchor) = &self.source_anchor {
            anchor.validate().map_err(|err| match err {
                DecisionCardError::SchemaMismatch { expected, observed } => {
                    TransferManifestError::SchemaMismatch { expected, observed }
                }
                other => TransferManifestError::MalformedPayload(format!(
                    "sourceAnchor invalid: {other}"
                )),
            })?;
        }

        Ok(())
    }

    /// Validates every schema bound, uniqueness constraint, root-last acyclicity, `totalBytes`
    /// accounting, `sourceAnchor`, and `closureDigest` pattern.
    pub fn validate(&self) -> Result<(), TransferManifestError> {
        self.validate_body()?;
        check_pattern_id(&self.closure_digest, "closureDigest")?;
        Ok(())
    }

    /// Enforces `SCHEMA-TRANSFER-MANIFEST-001`'s compatibility rule:
    /// "root-last; object and closure identities immutable".
    ///
    /// Two manifests for the same transfer root or manifest identity MUST be bit-for-bit
    /// identical across every object, length, role, repair group, policy, anchor, and closure
    /// digest; silent mutation of object or closure identities fails closed with
    /// `RecoveryClass::RebaseRequired`.
    pub fn verify_immutable_identity(&self, prior: &Self) -> Result<(), TransferManifestError> {
        self.validate()?;
        prior.validate()?;
        if self != prior {
            return Err(TransferManifestError::CompatibilityViolation(
                "transfer manifest drifted across replay (object or closure identity is immutable)"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    /// Verifies that an observed publication order `published_ids` obeys the root-last invariant:
    /// every declared child in `self.children` MUST appear strictly before `self.root_id` (and
    /// before `self.manifest_id` if present), and `self.root_id` MUST appear in `published_ids`.
    pub fn verify_root_last_order(
        &self,
        published_ids: &[&str],
    ) -> Result<(), TransferManifestError> {
        self.validate()?;
        let root_pos = published_ids
            .iter()
            .position(|id| *id == self.root_id)
            .ok_or_else(|| {
                TransferManifestError::RootLastViolation(format!(
                    "rootId '{}' missing from publication sequence",
                    self.root_id
                ))
            })?;
        let manifest_pos = published_ids.iter().position(|id| *id == self.manifest_id);

        for child in &self.children {
            let child_pos = published_ids
                .iter()
                .position(|id| *id == child.id)
                .ok_or_else(|| {
                    TransferManifestError::RootLastViolation(format!(
                        "child '{}' missing before rootId '{}' publication",
                        child.id, self.root_id
                    ))
                })?;
            if child_pos >= root_pos {
                return Err(TransferManifestError::RootLastViolation(format!(
                    "child '{}' published at index {child_pos} after/at rootId '{}' at index {root_pos}",
                    child.id, self.root_id
                )));
            }
            if let Some(mpos) = manifest_pos
                && child_pos >= mpos
            {
                return Err(TransferManifestError::RootLastViolation(format!(
                    "child '{}' published at index {child_pos} after/at manifestId '{}' at index {mpos}",
                    child.id, self.manifest_id
                )));
            }
        }
        Ok(())
    }

    /// Encodes this manifest into its versioned checksummed `FSSTMF01` binary wire envelope.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, TransferManifestError> {
        self.validate()?;
        let payload = self.canonical_bytes();
        let total_len = 8 + 4 + 4 + payload.len() + 32;
        if total_len > MAX_TRANSFER_MANIFEST_WIRE_BYTES {
            return Err(TransferManifestError::Oversized {
                limit: MAX_TRANSFER_MANIFEST_WIRE_BYTES,
                actual: total_len,
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| TransferManifestError::Oversized {
                limit: MAX_TRANSFER_MANIFEST_WIRE_BYTES,
                actual: total_len,
            })?;
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&TRANSFER_MANIFEST_WIRE_MAGIC);
        out.extend_from_slice(&TRANSFER_MANIFEST_FORMAT_VERSION.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&payload);
        let checksum = wire_checksum(&out)?;
        out.extend_from_slice(&checksum);
        Ok(out)
    }

    /// Strictly decodes and verifies an `FSSTMF01` binary wire envelope, preserving typed
    /// `SchemaMismatch`, `RootLastViolation`, and `Contract` diagnostics.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, TransferManifestError> {
        if bytes.len() > MAX_TRANSFER_MANIFEST_WIRE_BYTES {
            return Err(TransferManifestError::Oversized {
                limit: MAX_TRANSFER_MANIFEST_WIRE_BYTES,
                actual: bytes.len(),
            });
        }
        if bytes.len() < 48 {
            return Err(TransferManifestError::Truncated);
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != TRANSFER_MANIFEST_WIRE_MAGIC {
            return Err(TransferManifestError::BadMagic(magic));
        }
        let version = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if version != TRANSFER_MANIFEST_FORMAT_VERSION {
            return Err(TransferManifestError::UnsupportedVersion(version));
        }
        let declared_len =
            u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
        let expected_total = 16usize
            .checked_add(declared_len)
            .and_then(|n| n.checked_add(32))
            .ok_or(TransferManifestError::Truncated)?;
        if bytes.len() < expected_total {
            return Err(TransferManifestError::Truncated);
        }
        if bytes.len() > expected_total {
            return Err(TransferManifestError::TrailingBytes);
        }
        let body_end = 16 + declared_len;
        let expected_checksum = wire_checksum(&bytes[..body_end])?;
        if bytes[body_end..] != expected_checksum {
            return Err(TransferManifestError::ChecksumMismatch);
        }
        let mut decoder = CanonicalDecoder::new(&bytes[16..body_end]);
        let manifest = Self::decode_wire_payload(&mut decoder)?;
        if !decoder.is_empty() {
            return Err(TransferManifestError::TrailingBytes);
        }
        manifest.validate()?;
        Ok(manifest)
    }

    fn encode_body_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(Self::SCHEMA);
        encoder.text(&self.root_id);
        encoder.text(&self.manifest_id);
        encoder.text(&self.object_class);
        encoder.u64(self.children.len() as u64);
        for child in &self.children {
            child.encode_canonical(encoder);
        }
        encoder.u64(self.total_bytes);
        encoder.text(&self.chunking_policy);
        encoder.text(&self.repair_policy);
        encoder.text(&self.encryption_context);
        match &self.source_anchor {
            Some(anchor) => {
                encoder.bool(true);
                anchor.encode_canonical(encoder);
            }
            None => encoder.bool(false),
        }
    }

    fn decode_wire_payload(
        decoder: &mut CanonicalDecoder<'_>,
    ) -> Result<Self, TransferManifestError> {
        let schema = decoder.text()?;
        if schema != Self::SCHEMA {
            return Err(TransferManifestError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let root_id = decode_pattern_id(decoder)?;
        let manifest_id = decode_pattern_id(decoder)?;
        let object_class = decode_bounded_str(decoder, MAX_TRANSFER_MANIFEST_STR_BYTES)?;

        let child_count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::CountBoundExceeded)?;
        // Each encoded child consumes at least:
        //   4 (id len) + 8 (min id) + 8 (length u64) + 4 (role len) + 1 (min role) + 1 (opt bool) = 26 bytes.
        if child_count > MAX_TRANSFER_MANIFEST_CHILDREN
            || child_count.saturating_mul(26) > decoder.remaining()
        {
            return Err(TransferManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut children = Vec::with_capacity(child_count);
        for _ in 0..child_count {
            children.push(TransferManifestChildV1::decode_canonical(decoder)?);
        }

        let total_bytes = decoder.u64()?;
        let chunking_policy = decode_bounded_str(decoder, MAX_TRANSFER_MANIFEST_STR_BYTES)?;
        let repair_policy = decode_bounded_str(decoder, MAX_TRANSFER_MANIFEST_STR_BYTES)?;
        let encryption_context = decode_bounded_str(decoder, MAX_TRANSFER_MANIFEST_STR_BYTES)?;
        let source_anchor = if decoder.bool()? {
            Some(EvidenceAnchorRecordV1::decode_canonical(decoder)?)
        } else {
            None
        };
        let closure_digest = decode_pattern_id(decoder)?;

        let manifest = Self {
            root_id,
            manifest_id,
            object_class,
            children,
            total_bytes,
            chunking_policy,
            repair_policy,
            encryption_context,
            source_anchor,
            closure_digest,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Emits deterministic sorted-key compact JSON strictly conforming to
    /// `schemas/transfer_manifest.v1.json`.
    pub fn to_canonical_json(&self) -> Result<String, TransferManifestError> {
        self.validate()?;
        let cap = 512usize
            .saturating_add(self.children.len().saturating_mul(128))
            .min(64 * 1024);
        let mut out = String::with_capacity(cap);
        out.push('{');

        // Strictly alphabetical root key emission matching `schemas/transfer_manifest.v1.json`:
        push_key(&mut out, "children");
        out.push('[');
        for (idx, child) in self.children.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_child_json(&mut out, child);
        }
        out.push(']');

        out.push(',');
        push_kv_str(&mut out, "chunkingPolicy", &self.chunking_policy);

        out.push(',');
        push_kv_str(&mut out, "closureDigest", &self.closure_digest);

        out.push(',');
        push_kv_str(&mut out, "encryptionContext", &self.encryption_context);

        out.push(',');
        push_kv_str(&mut out, "manifestId", &self.manifest_id);

        out.push(',');
        push_kv_str(&mut out, "objectClass", &self.object_class);

        out.push(',');
        push_kv_str(&mut out, "repairPolicy", &self.repair_policy);

        out.push(',');
        push_kv_str(&mut out, "rootId", &self.root_id);

        out.push(',');
        push_kv_str(&mut out, "schema", Self::SCHEMA);

        out.push(',');
        push_key(&mut out, "sourceAnchor");
        match &self.source_anchor {
            Some(anchor) => anchor.write_canonical_json(&mut out),
            None => out.push_str("null"),
        }

        out.push(',');
        push_key(&mut out, "totalBytes");
        let _ = write!(out, "{}", self.total_bytes);

        out.push('}');
        Ok(out)
    }

    /// Strictly parses JSON text conforming to `schemas/transfer_manifest.v1.json`.
    pub fn from_json(text: &str) -> Result<Self, TransferManifestError> {
        let val = json_input::parse(text)
            .map_err(|e| TransferManifestError::MalformedPayload(e.to_string()))?;
        Self::from_json_value(&val)
    }

    /// Strictly decodes a parsed [`json_input::Value`] conforming to
    /// `schemas/transfer_manifest.v1.json`.
    pub fn from_json_value(value: &Value) -> Result<Self, TransferManifestError> {
        const ALLOWED: &[&str] = &[
            "schema",
            "rootId",
            "manifestId",
            "objectClass",
            "children",
            "totalBytes",
            "chunkingPolicy",
            "repairPolicy",
            "encryptionContext",
            "sourceAnchor",
            "closureDigest",
        ];
        let obj = value.object().ok_or_else(|| {
            TransferManifestError::MalformedPayload(
                "transfer_manifest root must be a JSON object".to_owned(),
            )
        })?;
        reject_unknown_keys(obj, ALLOWED, "transfer_manifest")?;

        let schema = req_str(obj, "schema")?;
        if schema != Self::SCHEMA {
            return Err(TransferManifestError::SchemaMismatch {
                expected: Self::SCHEMA,
                observed: schema.to_owned(),
            });
        }
        let root_id = req_str(obj, "rootId")?.to_owned();
        let manifest_id = req_str(obj, "manifestId")?.to_owned();
        let object_class = req_str(obj, "objectClass")?.to_owned();

        let children_arr = obj
            .get("children")
            .ok_or_else(|| TransferManifestError::MalformedPayload("missing children".to_owned()))?
            .array()
            .ok_or_else(|| {
                TransferManifestError::MalformedPayload("children must be JSON array".to_owned())
            })?;
        if children_arr.len() > MAX_TRANSFER_MANIFEST_CHILDREN {
            return Err(TransferManifestError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        let mut children = Vec::with_capacity(children_arr.len());
        for (idx, item) in children_arr.iter().enumerate() {
            children.push(parse_child_json(item, idx)?);
        }

        let total_bytes = req_u64(obj, "totalBytes", "transfer_manifest")?;
        let chunking_policy = req_str(obj, "chunkingPolicy")?.to_owned();
        let repair_policy = req_str(obj, "repairPolicy")?.to_owned();
        let encryption_context = req_str(obj, "encryptionContext")?.to_owned();

        let anchor_val = obj.get("sourceAnchor").ok_or_else(|| {
            TransferManifestError::MalformedPayload("missing sourceAnchor".to_owned())
        })?;
        let source_anchor = match anchor_val {
            Value::Null => None,
            other => Some(EvidenceAnchorRecordV1::from_json_value(other).map_err(
                |err| match err {
                    DecisionCardError::SchemaMismatch { expected, observed } => {
                        TransferManifestError::SchemaMismatch { expected, observed }
                    }
                    other_err => TransferManifestError::MalformedPayload(format!(
                        "sourceAnchor invalid: {other_err}"
                    )),
                },
            )?),
        };

        let closure_digest = req_str(obj, "closureDigest")?.to_owned();

        let manifest = Self {
            root_id,
            manifest_id,
            object_class,
            children,
            total_bytes,
            chunking_policy,
            repair_policy,
            encryption_context,
            source_anchor,
            closure_digest,
        };
        manifest.validate()?;
        Ok(manifest)
    }
}

impl CanonicalEncode for TransferManifestV1 {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.encode_body_canonical(encoder);
        encoder.text(&self.closure_digest);
    }
}

impl CanonicalDecode for TransferManifestV1 {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Self::decode_wire_payload(decoder).map_err(|err| match err {
            TransferManifestError::Contract(ce) => ce,
            _ => ContractError::InvalidIdentifier,
        })
    }
}

fn wire_checksum(prefix: &[u8]) -> Result<[u8; 32], ContractError> {
    let mut hasher = Sha256Hasher::new();
    hasher.update(TransferManifestV1::SCHEMA.as_bytes());
    hasher.update(&[0]);
    hasher.update(prefix);
    hasher.finalize()
}

fn is_valid_pattern_id(val: &str) -> bool {
    let bytes = val.as_bytes();
    if bytes.len() < MIN_TRANSFER_MANIFEST_ID_BYTES || bytes.len() > MAX_TRANSFER_MANIFEST_STR_BYTES
    {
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

fn check_pattern_id(val: &str, field: &str) -> Result<(), TransferManifestError> {
    if !is_valid_pattern_id(val) {
        return Err(TransferManifestError::MalformedPayload(format!(
            "{field} must match ^[a-z0-9][a-z0-9:+._-]{{7,255}}$"
        )));
    }
    Ok(())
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

fn check_nonempty_str(val: &str, max_len: usize, field: &str) -> Result<(), TransferManifestError> {
    if val.trim().is_empty() || val.len() > max_len || has_forbidden_char(val) {
        return Err(TransferManifestError::MalformedPayload(format!(
            "{field} must be 1..={max_len} non-whitespace bytes without forbidden chars"
        )));
    }
    Ok(())
}

fn encode_opt_text(encoder: &mut CanonicalEncoder, val: Option<&str>) {
    match val {
        Some(s) => {
            encoder.bool(true);
            encoder.text(s);
        }
        None => encoder.bool(false),
    }
}

fn decode_pattern_id(decoder: &mut CanonicalDecoder<'_>) -> Result<String, ContractError> {
    let s = decoder.text()?;
    if !is_valid_pattern_id(s) {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(s.to_owned())
}

fn decode_bounded_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<String, ContractError> {
    let s = decoder.text()?;
    if s.trim().is_empty() || s.len() > max_len || has_forbidden_char(s) {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(s.to_owned())
}

fn decode_opt_bounded_str(
    decoder: &mut CanonicalDecoder<'_>,
    max_len: usize,
) -> Result<Option<String>, ContractError> {
    if decoder.bool()? {
        Ok(Some(decode_bounded_str(decoder, max_len)?))
    } else {
        Ok(None)
    }
}

fn write_child_json(out: &mut String, child: &TransferManifestChildV1) {
    out.push('{');
    push_kv_str(out, "id", &child.id);
    out.push(',');
    push_key(out, "length");
    let _ = write!(out, "{}", child.length);
    out.push(',');
    push_opt_str(out, "repairGroup", child.repair_group.as_deref());
    out.push(',');
    push_kv_str(out, "role", &child.role);
    out.push('}');
}

fn parse_child_json(
    val: &Value,
    idx: usize,
) -> Result<TransferManifestChildV1, TransferManifestError> {
    const ALLOWED: &[&str] = &["id", "length", "role", "repairGroup"];
    let ctx = format!("children[{idx}]");
    let obj = val.object().ok_or_else(|| {
        TransferManifestError::MalformedPayload(format!("{ctx} must be JSON object"))
    })?;
    reject_unknown_keys(obj, ALLOWED, &ctx)?;
    let id = req_str(obj, "id")?.to_owned();
    let length = req_u64(obj, "length", &ctx)?;
    let role = req_str(obj, "role")?.to_owned();
    let repair_group = match obj.get("repairGroup") {
        None | Some(Value::Null) => None,
        Some(Value::Text(s)) => Some(s.clone()),
        Some(_) => {
            return Err(TransferManifestError::MalformedPayload(format!(
                "{ctx}.repairGroup must be string or null"
            )));
        }
    };
    let child = TransferManifestChildV1 {
        id,
        length,
        role,
        repair_group,
    };
    child.validate(idx)?;
    Ok(child)
}

fn reject_unknown_keys(
    obj: &BTreeMap<String, Value>,
    allowed: &[&str],
    context: &str,
) -> Result<(), TransferManifestError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(TransferManifestError::MalformedPayload(format!(
                "unknown property '{k}' in {context} (additionalProperties: false)"
            )));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, Value>,
    key: &str,
) -> Result<&'a str, TransferManifestError> {
    obj.get(key)
        .ok_or_else(|| TransferManifestError::MalformedPayload(format!("missing {key}")))?
        .text()
        .ok_or_else(|| TransferManifestError::MalformedPayload(format!("{key} must be string")))
}

fn req_u64(
    obj: &BTreeMap<String, Value>,
    key: &str,
    ctx: &str,
) -> Result<u64, TransferManifestError> {
    let val = obj
        .get(key)
        .ok_or_else(|| TransferManifestError::MalformedPayload(format!("missing {ctx}.{key}")))?;
    match val {
        Value::Number(raw) if !raw.starts_with('+') => raw.parse::<u64>().map_err(|_| {
            TransferManifestError::MalformedPayload(format!("{ctx}.{key} must be unsigned integer"))
        }),
        Value::Number(_) => Err(TransferManifestError::MalformedPayload(format!(
            "{ctx}.{key} must be canonical unsigned JSON integer"
        ))),
        _ => Err(TransferManifestError::MalformedPayload(format!(
            "{ctx}.{key} must be integer"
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
