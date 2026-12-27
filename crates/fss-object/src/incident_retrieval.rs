#![forbid(unsafe_code)]
//! Deterministic incident archive retrieval and independent verification (`FSS-068`, `fss-x4a.13.8`).
//!
//! Verifies an archived incident object graph independently of local source media (`INV-046`,
//! `INV-047`, `INV-048`, `INV-066`, `INV-067`, `INV-075`):
//! - **Authority-before-read:** checks explicit principal capability scope and allowed incident
//!   roots BEFORE touching any retrieved payload bytes or expanding manifest children.
//! - **Non-collapse custody ladder:** enforces [`CustodyLevel`] floors (`Staged`, `Verified`,
//!   `Visible`, `Durable`, `Replicated`, `Protected`, `Retrievable`) so a staged or merely
//!   replicated object NEVER satisfies `Retrievable`.
//! - **Independent rehash + closure + encryption-context binding:** independently rehashes every
//!   retrieved object (`ContentDigest::sha256(&bytes) == digest`), parses every [`ObjectManifest`]
//!   via canonical bytes, traverses the full child closure without cycles, and verifies optional
//!   [`EncryptionContextManifest`] coverage for every retrieved leaf object without exposing secrets.
//! - **Honest uncertainty preservation:** missing, corrupt, tombstoned, below-floor, or remote
//!   `indeterminate` observations NEVER upgrade to `VerifiedRetrievableComplete` and retain partial
//!   verified evidence alongside exact diagnostic lists in a tamper-evident [`IncidentRetrievalReceipt`].

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, EvidenceBundleEnvironmentV1, EvidenceBundleError, EvidenceBundleObjectV1,
    EvidenceBundleReplayV1, EvidenceBundleRetentionStateV1, EvidenceBundleV1, Generation,
    MAX_EVIDENCE_BUNDLE_OBJECTS, TimestampNs,
};

use crate::ObjectManifest;
use crate::closure::CustodyLevel;
use crate::encryption::EncryptionContextManifest;

/// Registered digest domain for canonical incident retrieval verification receipts
/// (`SCHEMA-DOMAIN-OBJECT-INCIDENT-RETRIEVAL-001`).
pub const INCIDENT_RETRIEVAL_RECEIPT_DOMAIN: &str = "fss.object.incident_retrieval_receipt.v1";

/// Canonical binary format version for [`IncidentRetrievalReceipt`].
pub const INCIDENT_RETRIEVAL_FORMAT_VERSION: u32 = 1;

/// Maximum objects traversed in one bounded incident retrieval verification pass.
pub const MAX_INCIDENT_OBJECTS: usize = 65_536;

/// Maximum cumulative bytes verified in one bounded incident retrieval pass (512 MiB).
pub const MAX_INCIDENT_BYTES: u64 = 512 * 1024 * 1024;

/// Maximum UTF-8 bytes in incident or principal labels.
pub const MAX_INCIDENT_LABEL_BYTES: usize = 128;

/// Explicit owner/operator authority scope required prior to reading or expanding an incident graph.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentRetrievalAuthority {
    /// Clean non-empty incident identifier.
    pub incident_id: String,
    /// Clean non-empty authorized principal identifier.
    pub principal_id: String,
    /// Content digest of the explicit authority grant / capability lease.
    pub authority_grant_digest: ContentDigest,
    /// Pinned archive/policy generation (`!= 0`).
    pub generation: Generation,
    /// Explicit set of incident root digests this authority grant is permitted to retrieve.
    pub allowed_incident_roots: BTreeSet<ContentDigest>,
    /// Minimum custody level required for every object in the verified incident closure.
    pub required_custody_floor: CustodyLevel,
    /// Hard object traversal ceiling (`1..=MAX_INCIDENT_OBJECTS`).
    pub max_objects: usize,
    /// Hard cumulative byte ceiling (`1..=MAX_INCIDENT_BYTES`).
    pub max_bytes: u64,
}

impl IncidentRetrievalAuthority {
    /// Fails closed on empty/malformed labels, zero generation, or invalid bounds.
    pub fn validate(&self) -> Result<(), IncidentRetrievalError> {
        if !is_clean_label(&self.incident_id)
            || !is_clean_label(&self.principal_id)
            || self.generation.0 == 0
            || self.max_objects == 0
            || self.max_objects > MAX_INCIDENT_OBJECTS
            || self.max_bytes == 0
            || self.max_bytes > MAX_INCIDENT_BYTES
        {
            return Err(IncidentRetrievalError::InvalidAuthority);
        }
        Ok(())
    }
}

/// One remotely retrieved archive object presented for independent verification (never from local
/// raw source custody).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetrievedObjectRecord {
    /// Expected content digest of this object.
    pub digest: ContentDigest,
    /// Exact retrieved bytes to rehash independently.
    pub bytes: Vec<u8>,
    /// Observed archive custody state reported for this object.
    pub observed_custody: CustodyLevel,
    /// Whether this object is an [`ObjectManifest`] whose child closure must be expanded.
    pub is_manifest: bool,
    /// Whether this object has been tombstoned/deleted under retention/deletion policy.
    pub tombstoned: bool,
    /// Whether remote observation for this object remained indeterminate (e.g., ambiguous S3 head).
    pub indeterminate_remote_state: bool,
}

/// Non-collapsed verification verdict for one incident archive retrieval drill.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IncidentRetrievalStatus {
    /// Complete incident closure verified via independent rehash, custody floor, and encryption context.
    VerifiedRetrievableComplete,
    /// Authority check refused before touching object bytes or expanding graph edges.
    UnauthorizedScope,
    /// One or more objects were missing, corrupt, tombstoned, uncovered by encryption context, or
    /// below the required custody floor; valid partial objects are preserved honestly.
    PartialCorruptOrMissing,
    /// One or more objects had indeterminate remote completion/visibility; never promoted to verified.
    IndeterminateRemoteObservation,
}

impl IncidentRetrievalStatus {
    /// Stable canonical machine label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedRetrievableComplete => "verified_retrievable_complete",
            Self::UnauthorizedScope => "unauthorized_scope",
            Self::PartialCorruptOrMissing => "partial_corrupt_or_missing",
            Self::IndeterminateRemoteObservation => "indeterminate_remote_observation",
        }
    }
}

impl CanonicalEncode for IncidentRetrievalStatus {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(match self {
            Self::VerifiedRetrievableComplete => 1,
            Self::UnauthorizedScope => 2,
            Self::PartialCorruptOrMissing => 3,
            Self::IndeterminateRemoteObservation => 4,
        });
    }
}

impl CanonicalDecode for IncidentRetrievalStatus {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::VerifiedRetrievableComplete),
            2 => Ok(Self::UnauthorizedScope),
            3 => Ok(Self::PartialCorruptOrMissing),
            4 => Ok(Self::IndeterminateRemoteObservation),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Typed fail-closed refusal for incident retrieval operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IncidentRetrievalError {
    /// Authority configuration, labels, or bounds are invalid.
    InvalidAuthority,
    /// Object count or cumulative byte budget exceeded before completing traversal.
    BudgetExceeded {
        /// Observed object count.
        objects: usize,
        /// Observed byte count.
        bytes: u64,
    },
    /// Cooperative cancellation observed before sealing verification receipt.
    Cancelled,
}

impl fmt::Display for IncidentRetrievalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAuthority => write!(f, "invalid incident retrieval authority"),
            Self::BudgetExceeded { objects, bytes } => {
                write!(
                    f,
                    "incident retrieval budget exceeded (objects={objects}, bytes={bytes})"
                )
            }
            Self::Cancelled => write!(f, "incident retrieval verification cancelled"),
        }
    }
}

impl std::error::Error for IncidentRetrievalError {}

fn is_clean_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_INCIDENT_LABEL_BYTES
        && !s
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn custody_to_u8(level: CustodyLevel) -> u8 {
    match level {
        CustodyLevel::Staged => 1,
        CustodyLevel::Verified => 2,
        CustodyLevel::Visible => 3,
        CustodyLevel::Durable => 4,
        CustodyLevel::Replicated => 5,
        CustodyLevel::Protected => 6,
        CustodyLevel::Retrievable => 7,
    }
}

fn custody_from_u8(tag: u8) -> Result<CustodyLevel, ContractError> {
    match tag {
        1 => Ok(CustodyLevel::Staged),
        2 => Ok(CustodyLevel::Verified),
        3 => Ok(CustodyLevel::Visible),
        4 => Ok(CustodyLevel::Durable),
        5 => Ok(CustodyLevel::Replicated),
        6 => Ok(CustodyLevel::Protected),
        7 => Ok(CustodyLevel::Retrievable),
        _ => Err(ContractError::InvalidIdentifier),
    }
}

/// Canonical, tamper-evident witness receipt for an incident archive retrieval & verification pass.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentRetrievalReceipt {
    /// Format version (`INCIDENT_RETRIEVAL_FORMAT_VERSION`).
    pub format_version: u32,
    /// Stable incident identifier.
    pub incident_id: String,
    /// Authorized principal identifier.
    pub principal_id: String,
    /// Authority grant digest.
    pub authority_grant_digest: ContentDigest,
    /// Pinned archive generation.
    pub generation: Generation,
    /// Target incident root manifest digest.
    pub incident_root: ContentDigest,
    /// Required custody floor evaluated against every node.
    pub required_custody_floor: CustodyLevel,
    /// Optional bound encryption-context manifest digest verified against all leaves.
    pub encryption_context_digest: Option<ContentDigest>,
    /// Verification timestamp.
    pub verified_at_ns: TimestampNs,
    /// Non-collapsed verification outcome.
    pub status: IncidentRetrievalStatus,
    /// Sorted unique digests of objects verified via independent SHA-256 rehash & custody floor.
    pub verified_objects: Vec<ContentDigest>,
    /// Cumulative verified bytes across `verified_objects`.
    pub verified_bytes: u64,
    /// Sorted unique digests missing from retrieved storage.
    pub missing_digests: Vec<ContentDigest>,
    /// Sorted unique digests whose bytes failed SHA-256 or canonical manifest decode.
    pub corrupt_digests: Vec<ContentDigest>,
    /// Sorted unique digests observed below `required_custody_floor`.
    pub below_custody_floor_digests: Vec<ContentDigest>,
    /// Sorted unique digests tombstoned/deleted.
    pub tombstoned_digests: Vec<ContentDigest>,
    /// Sorted unique digests whose remote observation remained indeterminate.
    pub indeterminate_digests: Vec<ContentDigest>,
    /// Sorted unique leaf digests not covered by the bound `EncryptionContextManifest`.
    pub uncovered_encryption_digests: Vec<ContentDigest>,
    /// Always `false`: retrieval verification operates strictly without reading local raw source.
    pub read_local_source: bool,
    /// Domain-separated SHA-256 digest over all fields above.
    pub receipt_digest: ContentDigest,
}

impl IncidentRetrievalReceipt {
    /// Recomputes the exact domain-separated SHA-256 digest over all canonical fields.
    #[must_use]
    pub fn computed_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(INCIDENT_RETRIEVAL_RECEIPT_DOMAIN);
        encoder.u32(self.format_version);
        encoder.text(&self.incident_id);
        encoder.text(&self.principal_id);
        encoder.digest(self.authority_grant_digest);
        encoder.u64(self.generation.0);
        encoder.digest(self.incident_root);
        encoder.u8(custody_to_u8(self.required_custody_floor));
        match self.encryption_context_digest {
            Some(d) => {
                encoder.u8(1);
                encoder.digest(d);
            }
            None => encoder.u8(0),
        }
        encoder.i128(self.verified_at_ns.0);
        self.status.encode_canonical(&mut encoder);
        encode_digest_list(&mut encoder, &self.verified_objects);
        encoder.u64(self.verified_bytes);
        encode_digest_list(&mut encoder, &self.missing_digests);
        encode_digest_list(&mut encoder, &self.corrupt_digests);
        encode_digest_list(&mut encoder, &self.below_custody_floor_digests);
        encode_digest_list(&mut encoder, &self.tombstoned_digests);
        encode_digest_list(&mut encoder, &self.indeterminate_digests);
        encode_digest_list(&mut encoder, &self.uncovered_encryption_digests);
        encoder.u8(u8::from(self.read_local_source));
        ContentDigest::sha256(&encoder.finish())
    }

    /// Returns `true` iff `receipt_digest` matches [`Self::computed_digest`].
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.receipt_digest == self.computed_digest()
    }

    /// Projects a verified, complete remote [`IncidentRetrievalReceipt`] into a canonical
    /// `fss-core` `SCHEMA-EVIDENCE-BUNDLE-001` (`fss.evidence_bundle.v1`) proof bundle.
    ///
    /// Fails closed unless:
    /// - `self.verify_digest()` passes (tamper-evident receipt integrity),
    /// - `self.status == IncidentRetrievalStatus::VerifiedRetrievableComplete` (incomplete,
    ///   unauthorized, corrupt, or indeterminate retrieval receipts can NEVER mint a proof bundle),
    /// - `!self.read_local_source` (independent archive verification invariant), and
    /// - `object_sizes` is an exact 1-to-1 bijection with `self.verified_objects` whose checked
    ///   sum equals `self.verified_bytes` (and any `uri_hints` keys belong to `self.verified_objects`).
    pub fn to_evidence_bundle_v1(
        &self,
        bundle_id: impl Into<String>,
        object_sizes: &BTreeMap<ContentDigest, u64>,
        uri_hints: Option<&BTreeMap<ContentDigest, String>>,
        environment: EvidenceBundleEnvironmentV1,
        replay: EvidenceBundleReplayV1,
    ) -> Result<EvidenceBundleV1, EvidenceBundleError> {
        if !self.verify_digest() {
            return Err(EvidenceBundleError::ChecksumMismatch);
        }
        if self.status != IncidentRetrievalStatus::VerifiedRetrievableComplete {
            return Err(EvidenceBundleError::ReplayIntegrityViolation(format!(
                "cannot export EvidenceBundleV1 from non-complete incident retrieval status '{}'",
                self.status.as_str()
            )));
        }
        if self.read_local_source {
            return Err(EvidenceBundleError::ReplayIntegrityViolation(
                "incident retrieval receipt illegally read local source".to_owned(),
            ));
        }
        if !self.missing_digests.is_empty()
            || !self.corrupt_digests.is_empty()
            || !self.below_custody_floor_digests.is_empty()
            || !self.tombstoned_digests.is_empty()
            || !self.indeterminate_digests.is_empty()
            || !self.uncovered_encryption_digests.is_empty()
        {
            return Err(EvidenceBundleError::ReplayIntegrityViolation(
                "cannot export EvidenceBundleV1 from incident retrieval receipt with non-empty defect lists"
                    .to_owned(),
            ));
        }
        if self.verified_objects.len() > MAX_EVIDENCE_BUNDLE_OBJECTS {
            return Err(EvidenceBundleError::Contract(
                ContractError::CountBoundExceeded,
            ));
        }
        if self.verified_objects.is_empty() || object_sizes.len() != self.verified_objects.len() {
            return Err(EvidenceBundleError::ReplayIntegrityViolation(format!(
                "object_sizes count ({}) != verified_objects count ({})",
                object_sizes.len(),
                self.verified_objects.len()
            )));
        }
        let verified_set: BTreeSet<ContentDigest> = self.verified_objects.iter().copied().collect();
        if verified_set.len() != self.verified_objects.len() {
            return Err(EvidenceBundleError::MalformedPayload(
                "duplicate digests in IncidentRetrievalReceipt.verified_objects".to_owned(),
            ));
        }
        if !verified_set.contains(&self.incident_root) {
            return Err(EvidenceBundleError::ReplayIntegrityViolation(
                "IncidentRetrievalReceipt.verified_objects does not include incident_root"
                    .to_owned(),
            ));
        }
        if let Some(hints) = uri_hints {
            for digest in hints.keys() {
                if !verified_set.contains(digest) {
                    return Err(EvidenceBundleError::MalformedPayload(format!(
                        "uri_hints references undeclared object '{digest}'"
                    )));
                }
            }
        }

        let mut objects = Vec::with_capacity(self.verified_objects.len());
        let mut total_bytes: u64 = 0;
        for &digest in &self.verified_objects {
            let Some(&size_bytes) = object_sizes.get(&digest) else {
                return Err(EvidenceBundleError::ReplayIntegrityViolation(format!(
                    "missing size_bytes for verified object '{digest}'"
                )));
            };
            total_bytes = total_bytes.checked_add(size_bytes).ok_or_else(|| {
                EvidenceBundleError::ReplayIntegrityViolation(
                    "sum of verified object sizes overflows u64".to_owned(),
                )
            })?;
            let role = if digest == self.incident_root {
                "incident_root".to_owned()
            } else {
                "verified_object".to_owned()
            };
            let uri_hint = uri_hints.and_then(|m| m.get(&digest).cloned());
            objects.push(EvidenceBundleObjectV1 {
                digest,
                role,
                size_bytes,
                retention_state: EvidenceBundleRetentionStateV1::Remote,
                uri_hint,
            });
        }
        if total_bytes != self.verified_bytes {
            return Err(EvidenceBundleError::ReplayIntegrityViolation(format!(
                "sum of object_sizes ({total_bytes}) != receipt.verified_bytes ({})",
                self.verified_bytes
            )));
        }

        let bundle = EvidenceBundleV1 {
            bundle_id: bundle_id.into(),
            created_at_ns: self.verified_at_ns.0,
            event_root: self.incident_root,
            objects,
            environment,
            replay,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

fn encode_digest_list(encoder: &mut CanonicalEncoder, list: &[ContentDigest]) {
    encoder.u64(list.len() as u64);
    for d in list {
        encoder.digest(*d);
    }
}

fn decode_sorted_digest_list(
    decoder: &mut CanonicalDecoder<'_>,
) -> Result<Vec<ContentDigest>, ContractError> {
    let count = usize::try_from(decoder.u64()?).map_err(|_| ContractError::InvalidIdentifier)?;
    // Prevent hostile wire pre-allocation beyond both MAX_INCIDENT_OBJECTS and remaining bytes
    // (each canonical ContentDigest occupies 1 algorithm tag byte + 32 digest bytes = 33 bytes).
    if count > MAX_INCIDENT_OBJECTS || count > decoder.remaining() / 33 {
        return Err(ContractError::InvalidIdentifier);
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(decoder.digest()?);
    }
    if !out.windows(2).all(|w| w[0] < w[1]) {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(out)
}

impl CanonicalEncode for IncidentRetrievalReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.format_version);
        encoder.text(&self.incident_id);
        encoder.text(&self.principal_id);
        encoder.digest(self.authority_grant_digest);
        encoder.u64(self.generation.0);
        encoder.digest(self.incident_root);
        encoder.u8(custody_to_u8(self.required_custody_floor));
        match self.encryption_context_digest {
            Some(d) => {
                encoder.u8(1);
                encoder.digest(d);
            }
            None => encoder.u8(0),
        }
        encoder.i128(self.verified_at_ns.0);
        self.status.encode_canonical(encoder);
        encode_digest_list(encoder, &self.verified_objects);
        encoder.u64(self.verified_bytes);
        encode_digest_list(encoder, &self.missing_digests);
        encode_digest_list(encoder, &self.corrupt_digests);
        encode_digest_list(encoder, &self.below_custody_floor_digests);
        encode_digest_list(encoder, &self.tombstoned_digests);
        encode_digest_list(encoder, &self.indeterminate_digests);
        encode_digest_list(encoder, &self.uncovered_encryption_digests);
        encoder.u8(u8::from(self.read_local_source));
        encoder.digest(self.receipt_digest);
    }
}

impl CanonicalDecode for IncidentRetrievalReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let format_version = decoder.u32()?;
        if format_version != INCIDENT_RETRIEVAL_FORMAT_VERSION {
            return Err(ContractError::InvalidIdentifier);
        }
        let incident_id = decoder.text()?.to_owned();
        let principal_id = decoder.text()?.to_owned();
        let authority_grant_digest = decoder.digest()?;
        let generation = Generation(decoder.u64()?);
        let incident_root = decoder.digest()?;
        let required_custody_floor = custody_from_u8(decoder.u8()?)?;
        let encryption_context_digest = match decoder.u8()? {
            0 => None,
            1 => Some(decoder.digest()?),
            _ => return Err(ContractError::InvalidIdentifier),
        };
        let verified_at_ns = TimestampNs(decoder.i128()?);
        let status = IncidentRetrievalStatus::decode_canonical(decoder)?;
        let verified_objects = decode_sorted_digest_list(decoder)?;
        let verified_bytes = decoder.u64()?;
        let missing_digests = decode_sorted_digest_list(decoder)?;
        let corrupt_digests = decode_sorted_digest_list(decoder)?;
        let below_custody_floor_digests = decode_sorted_digest_list(decoder)?;
        let tombstoned_digests = decode_sorted_digest_list(decoder)?;
        let indeterminate_digests = decode_sorted_digest_list(decoder)?;
        let uncovered_encryption_digests = decode_sorted_digest_list(decoder)?;
        let read_local_source = match decoder.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ContractError::InvalidIdentifier),
        };
        let receipt_digest = decoder.digest()?;

        if !is_clean_label(&incident_id)
            || !is_clean_label(&principal_id)
            || generation.0 == 0
            || read_local_source
            || verified_bytes > MAX_INCIDENT_BYTES
            || (verified_objects.is_empty() && verified_bytes != 0)
        {
            return Err(ContractError::InvalidIdentifier);
        }

        // Every digest across verified and defect sets must be pairwise disjoint and bounded.
        let mut all_seen = BTreeSet::new();
        for list in [
            &verified_objects,
            &missing_digests,
            &corrupt_digests,
            &below_custody_floor_digests,
            &tombstoned_digests,
            &indeterminate_digests,
            &uncovered_encryption_digests,
        ] {
            for &d in list {
                if !all_seen.insert(d) || all_seen.len() > MAX_INCIDENT_OBJECTS {
                    return Err(ContractError::InvalidIdentifier);
                }
            }
        }

        // Strict non-collapse status invariants enforced even against recomputed SHA-256 forgeries!
        let has_hard_defect = !missing_digests.is_empty()
            || !corrupt_digests.is_empty()
            || !below_custody_floor_digests.is_empty()
            || !tombstoned_digests.is_empty()
            || !uncovered_encryption_digests.is_empty();
        let has_indeterminate = !indeterminate_digests.is_empty();
        let status_valid = match status {
            IncidentRetrievalStatus::VerifiedRetrievableComplete => {
                verified_objects.binary_search(&incident_root).is_ok()
                    && !has_hard_defect
                    && !has_indeterminate
            }
            IncidentRetrievalStatus::UnauthorizedScope => {
                verified_objects.is_empty()
                    && verified_bytes == 0
                    && !has_hard_defect
                    && !has_indeterminate
            }
            IncidentRetrievalStatus::PartialCorruptOrMissing => has_hard_defect,
            IncidentRetrievalStatus::IndeterminateRemoteObservation => {
                !has_hard_defect && has_indeterminate
            }
        };
        if !status_valid {
            return Err(ContractError::InvalidIdentifier);
        }

        let receipt = Self {
            format_version,
            incident_id,
            principal_id,
            authority_grant_digest,
            generation,
            incident_root,
            required_custody_floor,
            encryption_context_digest,
            verified_at_ns,
            status,
            verified_objects,
            verified_bytes,
            missing_digests,
            corrupt_digests,
            below_custody_floor_digests,
            tombstoned_digests,
            indeterminate_digests,
            uncovered_encryption_digests,
            read_local_source,
            receipt_digest,
        };
        if !receipt.verify_digest() {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(receipt)
    }
}

/// Independently verifies an archived incident object graph starting from `incident_root`,
/// strictly enforcing authority-before-read, independent SHA-256 verification, non-collapsed
/// [`CustodyLevel`] floors, optional [`EncryptionContextManifest`] coverage, bounded work, and
/// cooperative cancellation.
pub fn verify_incident_retrieval(
    authority: &IncidentRetrievalAuthority,
    incident_root: ContentDigest,
    retrieved_objects: &BTreeMap<ContentDigest, RetrievedObjectRecord>,
    encryption_context: Option<&EncryptionContextManifest>,
    verified_at_ns: TimestampNs,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<IncidentRetrievalReceipt, IncidentRetrievalError> {
    authority.validate()?;
    if is_cancelled() {
        return Err(IncidentRetrievalError::Cancelled);
    }

    if let Some(ctx) = encryption_context
        && (ctx.generation.0 == 0 || ctx.protected_objects.is_empty())
    {
        return Err(IncidentRetrievalError::InvalidAuthority);
    }
    let enc_ctx_digest = encryption_context.map(EncryptionContextManifest::digest);

    // Authority-before-read: unauthorized root NEVER reads object bytes or expands graph edges!
    if !authority.allowed_incident_roots.contains(&incident_root) {
        let mut receipt = IncidentRetrievalReceipt {
            format_version: INCIDENT_RETRIEVAL_FORMAT_VERSION,
            incident_id: authority.incident_id.clone(),
            principal_id: authority.principal_id.clone(),
            authority_grant_digest: authority.authority_grant_digest,
            generation: authority.generation,
            incident_root,
            required_custody_floor: authority.required_custody_floor,
            encryption_context_digest: enc_ctx_digest,
            verified_at_ns,
            status: IncidentRetrievalStatus::UnauthorizedScope,
            verified_objects: Vec::new(),
            verified_bytes: 0,
            missing_digests: Vec::new(),
            corrupt_digests: Vec::new(),
            below_custody_floor_digests: Vec::new(),
            tombstoned_digests: Vec::new(),
            indeterminate_digests: Vec::new(),
            uncovered_encryption_digests: Vec::new(),
            read_local_source: false,
            receipt_digest: ContentDigest::sha256(b"pending"),
        };
        receipt.receipt_digest = receipt.computed_digest();
        return Ok(receipt);
    }

    let protected_set: Option<BTreeSet<ContentDigest>> =
        encryption_context.map(|ctx| ctx.protected_objects.iter().copied().collect());

    let mut queue = VecDeque::new();
    let mut visited = BTreeSet::new();
    queue.push_back(incident_root);
    visited.insert(incident_root);

    let mut verified_objects = BTreeSet::new();
    let mut verified_bytes: u64 = 0;
    let mut scanned_bytes: u64 = 0;
    let mut missing_digests = BTreeSet::new();
    let mut corrupt_digests = BTreeSet::new();
    let mut below_custody_floor_digests = BTreeSet::new();
    let mut tombstoned_digests = BTreeSet::new();
    let mut indeterminate_digests = BTreeSet::new();
    let mut uncovered_encryption_digests = BTreeSet::new();
    let mut visited_count: usize = 0;

    while let Some(digest) = queue.pop_front() {
        if is_cancelled() {
            return Err(IncidentRetrievalError::Cancelled);
        }
        visited_count = visited_count.saturating_add(1);
        if visited_count > authority.max_objects {
            return Err(IncidentRetrievalError::BudgetExceeded {
                objects: visited_count,
                bytes: scanned_bytes,
            });
        }

        let Some(record) = retrieved_objects.get(&digest) else {
            missing_digests.insert(digest);
            continue;
        };

        if record.tombstoned {
            tombstoned_digests.insert(digest);
            continue;
        }

        if record.indeterminate_remote_state {
            indeterminate_digests.insert(digest);
            continue;
        }

        // Enforce cumulative byte scan budget BEFORE SHA-256 hashing so even a flood of corrupt
        // or below-floor blobs cannot exceed `authority.max_bytes` total hashed bytes.
        let obj_len = record.bytes.len() as u64;
        let next_scanned =
            scanned_bytes
                .checked_add(obj_len)
                .ok_or(IncidentRetrievalError::BudgetExceeded {
                    objects: visited_count,
                    bytes: u64::MAX,
                })?;
        if next_scanned > authority.max_bytes {
            return Err(IncidentRetrievalError::BudgetExceeded {
                objects: visited_count,
                bytes: next_scanned,
            });
        }
        scanned_bytes = next_scanned;

        // Independent SHA-256 digest check over retrieved bytes.
        if record.digest != digest || ContentDigest::sha256(&record.bytes) != digest {
            corrupt_digests.insert(digest);
            continue;
        }

        // Non-collapsed custody floor enforcement.
        if record.observed_custody < authority.required_custody_floor {
            below_custody_floor_digests.insert(digest);
            continue;
        }

        let next_bytes =
            verified_bytes
                .checked_add(obj_len)
                .ok_or(IncidentRetrievalError::BudgetExceeded {
                    objects: visited_count,
                    bytes: u64::MAX,
                })?;
        if next_bytes > authority.max_bytes {
            return Err(IncidentRetrievalError::BudgetExceeded {
                objects: visited_count,
                bytes: next_bytes,
            });
        }

        // Incident root MUST be a valid ObjectManifest; a non-manifest root cannot stand in for closure.
        if digest == incident_root && !record.is_manifest {
            corrupt_digests.insert(digest);
            continue;
        }

        if record.is_manifest {
            let Ok(manifest) = ObjectManifest::from_canonical_bytes(&record.bytes) else {
                corrupt_digests.insert(digest);
                continue;
            };
            if manifest.root() != digest {
                corrupt_digests.insert(digest);
                continue;
            }
            for &child in manifest.children() {
                if visited.insert(child) {
                    queue.push_back(child);
                }
            }
        } else if let Some(ref protected) = protected_set
            && !protected.contains(&digest)
        {
            uncovered_encryption_digests.insert(digest);
            continue;
        }

        verified_objects.insert(digest);
        verified_bytes = next_bytes;
    }

    let has_hard_defect = !missing_digests.is_empty()
        || !corrupt_digests.is_empty()
        || !below_custody_floor_digests.is_empty()
        || !tombstoned_digests.is_empty()
        || !uncovered_encryption_digests.is_empty();
    let status = if has_hard_defect {
        IncidentRetrievalStatus::PartialCorruptOrMissing
    } else if !indeterminate_digests.is_empty() {
        IncidentRetrievalStatus::IndeterminateRemoteObservation
    } else {
        IncidentRetrievalStatus::VerifiedRetrievableComplete
    };

    let mut receipt = IncidentRetrievalReceipt {
        format_version: INCIDENT_RETRIEVAL_FORMAT_VERSION,
        incident_id: authority.incident_id.clone(),
        principal_id: authority.principal_id.clone(),
        authority_grant_digest: authority.authority_grant_digest,
        generation: authority.generation,
        incident_root,
        required_custody_floor: authority.required_custody_floor,
        encryption_context_digest: enc_ctx_digest,
        verified_at_ns,
        status,
        verified_objects: verified_objects.into_iter().collect(),
        verified_bytes,
        missing_digests: missing_digests.into_iter().collect(),
        corrupt_digests: corrupt_digests.into_iter().collect(),
        below_custody_floor_digests: below_custody_floor_digests.into_iter().collect(),
        tombstoned_digests: tombstoned_digests.into_iter().collect(),
        indeterminate_digests: indeterminate_digests.into_iter().collect(),
        uncovered_encryption_digests: uncovered_encryption_digests.into_iter().collect(),
        read_local_source: false,
        receipt_digest: ContentDigest::sha256(b"pending"),
    };
    receipt.receipt_digest = receipt.computed_digest();
    Ok(receipt)
}

pub use simulator_engine::{
    CAP_INCIDENT_RETRIEVE, ERR_AUTHORITY, ERR_BASIS_DRIFT, ERR_BUDGET, ERR_CANCELLED, ERR_CORRUPT,
    ERR_CUSTODY, ERR_CYCLE_OR_DEPTH, ERR_DURABILITY, ERR_ENCRYPTION, ERR_EXPIRED,
    ERR_INDETERMINATE, ERR_INPUT, ERR_MISSING, ERR_PRIVACY, ERR_SECRET, ERR_STALE_GEN, ERR_TAMPER,
    ERR_WITNESS, EncryptionContextBinding, FetchedObject, INCIDENT_RETRIEVAL_CLOSURE_DOMAIN,
    INCIDENT_RETRIEVAL_REQUEST_DOMAIN, InMemoryArchiveBackend, IncidentArchiveBackend,
    IncidentRetrievalRequest, IncidentRetrievalState, MAX_RETRIEVAL_BACKEND_OPS,
    MAX_RETRIEVAL_BYTES, MAX_RETRIEVAL_DEPTH, MAX_RETRIEVAL_LABEL_BYTES, MAX_RETRIEVAL_OBJECTS,
    MAX_RETRIEVAL_RETRIES_PER_OBJECT, PrivacyRetrievalClass, RetrievalBackendError,
    RetrievalBudget, RetrievalCancelPoint, RetrievalCostRow, RetrievalRecoveryClass,
    RetrievalVerificationError, SimulatorArchiveBackend, VerifiedObjectRecord,
    compute_closure_digest, contains_secret_or_credential_pattern, retrieve_and_verify_incident,
    simulator_object_key, verify_retrieval_receipt,
};

pub mod simulator_engine {
    //! Incident retrieval and verification engine (`FSS-068` / `fss-x4a.13.8`).
    //!
    //! Retrieves archived immutable object graphs (a canonical [`ObjectManifest`] root,
    //! declared nested sub-manifests, typed metadata objects, and leaf payloads) from a
    //! local or remote archive backend into an isolated local verification custody store
    //! ([`InMemoryObjectStore`]), independently re-hashing every byte, verifying full
    //! graph closure, checking optional [`EncryptionContextManifest`] bindings and
    //! [`RetrievabilityWitness`] proofs, and publishing manifests strictly child-first /
    //! root-last ONLY after the entire closure is verified.
    //!
    //! ## Architectural guarantees
    //!
    //! - **Non-collapsed terminal states:** `Verified` is strictly distinct from `Planned`,
    //!   `Fetching`, `Staged`, `PartialPreserved`, `Cancelled`, `Indeterminate`,
    //!   `QuarantinedCorrupt`, and `Refused`.
    //! - **Root-last target custody:** Any missing object, digest mismatch, eventual-lag
    //!   unavailability, encryption mismatch, witness failure, budget exhaustion, or
    //!   cooperative cancellation leaves ZERO published manifest roots in the target
    //!   custody store while preserving already-verified partial child objects.
    //! - **No ambient or elevated authority:** Explicit [`IncidentRetrievalAuthority`]
    //!   with principal, active capability, privacy projection, exact `ContractBasis`,
    //!   authority generation, lease fence, and explicit caller clock/expiry is checked
    //!   before touching any backend or store. Successful verification never grants effect
    //!   authority, never mutates the canonical ledger, and never certifies physical absence.
    //! - **Hostile-byte & secret hygiene:** Every fetched object is re-hashed before
    //!   custody verification; nested manifests are traversed only when explicitly declared
    //!   so opaque leaf bytes never acquire graph authority; credentials and secret tokens
    //!   are rejected fail-closed and never echoed in receipts or logs.

    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt;

    use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, Generation, TimestampNs};

    use crate::encryption::{CipherSuite, EncryptionContextManifest};
    use crate::provider::remote_simulator::{
        ConditionalPrecondition, RemoteObjectError, RemoteProviderSimulator,
    };
    use crate::provider::{
        ObjectStoreProvider, ProviderError, PublicationState, RetrievabilityWitness,
    };
    use crate::{InMemoryObjectStore, ObjectError, ObjectManifest};

    /// Canonical digest domain for an incident retrieval request (`SCHEMA-DOMAIN-INCIDENT-RETRIEVAL-REQUEST-001`).
    pub const INCIDENT_RETRIEVAL_REQUEST_DOMAIN: &str = "fss.incident_retrieval_request.v1";

    /// Canonical digest domain for a verified incident closure digest (`SCHEMA-DOMAIN-INCIDENT-RETRIEVAL-CLOSURE-001`).
    pub const INCIDENT_RETRIEVAL_CLOSURE_DOMAIN: &str = "fss.incident_retrieval_closure.v1";

    /// Canonical digest domain for a sealed incident retrieval receipt (`SCHEMA-DOMAIN-INCIDENT-RETRIEVAL-RECEIPT-001`).
    pub const INCIDENT_RETRIEVAL_RECEIPT_DOMAIN: &str = "fss.incident_retrieval_receipt.v1";

    /// Durable format version for incident retrieval requests and receipts.
    pub const INCIDENT_RETRIEVAL_FORMAT_VERSION: u32 = 1;

    /// Required capability identity for incident archive retrieval.
    pub const CAP_INCIDENT_RETRIEVE: &str = "CAP-INCIDENT-RETRIEVE-001";

    /// Hard upper bound on unique objects retrieved in one incident request.
    pub const MAX_RETRIEVAL_OBJECTS: usize = 4_096;

    /// Hard upper bound on cumulative bytes fetched in one incident request (128 MiB).
    pub const MAX_RETRIEVAL_BYTES: u64 = 128 * 1024 * 1024;

    /// Hard upper bound on nested manifest depth.
    pub const MAX_RETRIEVAL_DEPTH: usize = 16;

    /// Hard upper bound on backend operations per request.
    pub const MAX_RETRIEVAL_BACKEND_OPS: u64 = 32_768;

    /// Hard upper bound on retries per object on retryable transient/rate-limit faults.
    pub const MAX_RETRIEVAL_RETRIES_PER_OBJECT: u32 = 8;

    /// Hard upper bound on UTF-8 label fields (`incident_id`, `request_id`, `principal`, `kind`).
    pub const MAX_RETRIEVAL_LABEL_BYTES: usize = 256;

    /// Registered typed error codes (never collapsed into generic strings).
    pub const ERR_AUTHORITY: &str = "ERR-INCIDENT-RETRIEVAL-AUTHORITY-001";
    /// Privacy projection refused incident retrieval.
    pub const ERR_PRIVACY: &str = "ERR-INCIDENT-RETRIEVAL-PRIVACY-001";
    /// Authority grant expired at explicit caller clock.
    pub const ERR_EXPIRED: &str = "ERR-INCIDENT-RETRIEVAL-EXPIRED-001";
    /// Stale authority generation or lease fence.
    pub const ERR_STALE_GEN: &str = "ERR-INCIDENT-RETRIEVAL-STALE-GEN-001";
    /// ContractBasis digest drifted from expected request basis.
    pub const ERR_BASIS_DRIFT: &str = "ERR-INCIDENT-RETRIEVAL-BASIS-DRIFT-001";
    /// Malformed or out-of-bounds request parameters.
    pub const ERR_INPUT: &str = "ERR-INCIDENT-RETRIEVAL-INPUT-001";
    /// Credential or secret pattern detected in request or metadata.
    pub const ERR_SECRET: &str = "ERR-INCIDENT-RETRIEVAL-SECRET-001";
    /// Required manifest or child object missing or retired on backend.
    pub const ERR_MISSING: &str = "ERR-INCIDENT-RETRIEVAL-MISSING-001";
    /// Digest mismatch, corrupt manifest encoding, or tampered bytes.
    pub const ERR_CORRUPT: &str = "ERR-INCIDENT-RETRIEVAL-CORRUPT-001";
    /// Manifest cycle or depth ceiling exceeded.
    pub const ERR_CYCLE_OR_DEPTH: &str = "ERR-INCIDENT-RETRIEVAL-CYCLE-001";
    /// Object publication state below required durability floor.
    pub const ERR_DURABILITY: &str = "ERR-INCIDENT-RETRIEVAL-DURABILITY-001";
    /// Encryption-context manifest binding or coverage check failed.
    pub const ERR_ENCRYPTION: &str = "ERR-INCIDENT-RETRIEVAL-ENCRYPTION-001";
    /// Retrievability witness probe failed or mismatched.
    pub const ERR_WITNESS: &str = "ERR-INCIDENT-RETRIEVAL-WITNESS-001";
    /// Eventual-consistency lag, lost acknowledgement, or exhausted transient outage.
    pub const ERR_INDETERMINATE: &str = "ERR-INCIDENT-RETRIEVAL-LAG-001";
    /// Object, byte, or backend-operation budget exhausted.
    pub const ERR_BUDGET: &str = "ERR-INCIDENT-RETRIEVAL-BUDGET-001";
    /// Cooperative cancellation requested before completion.
    pub const ERR_CANCELLED: &str = "ERR-INCIDENT-RETRIEVAL-CANCELLED-001";
    /// Target local custody store refused staging or publication.
    pub const ERR_CUSTODY: &str = "ERR-INCIDENT-RETRIEVAL-CUSTODY-001";
    /// Standalone receipt or target-custody verification detected tampering/inconsistency.
    pub const ERR_TAMPER: &str = "ERR-INCIDENT-RETRIEVAL-TAMPER-001";

    /// Distinct incident retrieval lifecycle states (never collapsed).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum IncidentRetrievalState {
        /// Request and authority validated prior to backend reads.
        Planned,
        /// Backend object fetches in progress.
        Fetching,
        /// All bytes fetched and staged locally, pending final closure/publication verification.
        Staged,
        /// Complete graph fetched, re-hashed, closure-verified, and published root-last.
        Verified,
        /// Valid fetched child objects preserved locally after non-corrupt failure/budget hit;
        /// root manifest was NOT published.
        PartialPreserved,
        /// Cooperatively cancelled with clean drain; zero root manifest published.
        Cancelled,
        /// Backend state ambiguous (eventual lag, lost acknowledgement, or exhausted retries);
        /// root manifest was NOT published.
        Indeterminate,
        /// Cryptographic corruption, manifest malformation, or cycle detected; quarantined,
        /// zero root manifest published.
        QuarantinedCorrupt,
        /// Rejected before touching backend or target custody (authority/privacy/expiry/input).
        Refused,
    }

    impl IncidentRetrievalState {
        /// Stable machine-readable spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::Planned => "planned",
                Self::Fetching => "fetching",
                Self::Staged => "staged",
                Self::Verified => "verified",
                Self::PartialPreserved => "partial_preserved",
                Self::Cancelled => "cancelled",
                Self::Indeterminate => "indeterminate",
                Self::QuarantinedCorrupt => "quarantined_corrupt",
                Self::Refused => "refused",
            }
        }

        const fn tag(self) -> u8 {
            match self {
                Self::Planned => 1,
                Self::Fetching => 2,
                Self::Staged => 3,
                Self::Verified => 4,
                Self::PartialPreserved => 5,
                Self::Cancelled => 6,
                Self::Indeterminate => 7,
                Self::QuarantinedCorrupt => 8,
                Self::Refused => 9,
            }
        }
    }

    /// Privacy projection governing incident retrieval scope.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum PrivacyRetrievalClass {
        /// Authorized operator retrieving redacted/evidence-scoped incident closure.
        AuthorizedOperatorRedacted,
        /// Owner-authorized full incident retrieval within explicit capability scope.
        OwnerFullIncident,
        /// Privacy projection forbids retrieval; fails closed before any read.
        Denied,
    }

    impl PrivacyRetrievalClass {
        /// Stable machine spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::AuthorizedOperatorRedacted => "authorized_operator_redacted",
                Self::OwnerFullIncident => "owner_full_incident",
                Self::Denied => "denied",
            }
        }

        const fn tag(self) -> u8 {
            match self {
                Self::AuthorizedOperatorRedacted => 1,
                Self::OwnerFullIncident => 2,
                Self::Denied => 3,
            }
        }
    }

    /// Typed recovery class for non-verified outcomes.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RetrievalRecoveryClass {
        /// Complete verification succeeded; no recovery required.
        None,
        /// Safe to retry identically (e.g., cooperative cancellation).
        SafeRetry,
        /// Back off and retry transient/rate-limited backend error.
        BackoffAndRetry,
        /// Re-issue request with higher object/byte/op budget.
        RetryWithHigherBudget,
        /// Reconcile eventual-consistency lag or lost acknowledgement after epoch advance.
        ReconcileEventualLag,
        /// Re-negotiate fresh ContractBasis, generation, lease fence, or non-expired grant.
        RebaseAuthority,
        /// Quarantine corrupted replica and trigger archive repair / alternate replica fetch.
        QuarantineAndRepair,
        /// Operator intervention required (missing object, privacy denial, secret leak, invalid input).
        OperatorActionRequired,
    }

    impl RetrievalRecoveryClass {
        /// Stable machine spelling.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::None => "none",
                Self::SafeRetry => "safe_retry",
                Self::BackoffAndRetry => "backoff_and_retry",
                Self::RetryWithHigherBudget => "retry_with_higher_budget",
                Self::ReconcileEventualLag => "reconcile_eventual_lag",
                Self::RebaseAuthority => "rebase_authority",
                Self::QuarantineAndRepair => "quarantine_and_repair",
                Self::OperatorActionRequired => "operator_action_required",
            }
        }

        const fn tag(self) -> u8 {
            match self {
                Self::None => 0,
                Self::SafeRetry => 1,
                Self::BackoffAndRetry => 2,
                Self::RetryWithHigherBudget => 3,
                Self::ReconcileEventualLag => 4,
                Self::RebaseAuthority => 5,
                Self::QuarantineAndRepair => 6,
                Self::OperatorActionRequired => 7,
            }
        }
    }

    /// Deterministic cooperative cancellation checkpoints (all precede root publication).
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RetrievalCancelPoint {
        /// Cancel immediately after authority validation, before any backend read.
        BeforeFetch,
        /// Cancel after root manifest fetch & decode, before fetching any children.
        AfterRootManifestFetch,
        /// Cancel after staging & verifying the N-th child object (0-based).
        AfterChildFetch(usize),
        /// Cancel before retrievability witness verification.
        BeforeWitnessVerification,
        /// Cancel after all objects are staged/verified, immediately before root-last publication.
        BeforeRootPublish,
    }

    /// Explicit authority, privacy, generation, and clock envelope for incident retrieval.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct IncidentRetrievalAuthority {
        /// Acting principal label (never ambient).
        pub principal: String,
        /// Capability token presented for retrieval (must equal [`CAP_INCIDENT_RETRIEVE`]).
        pub capability: String,
        /// Whether the capability grant is currently active (false = revoked).
        pub capability_active: bool,
        /// Privacy projection class controlling retrieval admission.
        pub privacy_projection: PrivacyRetrievalClass,
        /// Active server/deployment ContractBasis digest.
        pub contract_basis_digest: ContentDigest,
        /// Authority generation pinned at request creation.
        pub expected_authority_generation: u64,
        /// Currently active authority generation.
        pub active_authority_generation: u64,
        /// Lease fence pinned by caller.
        pub lease_fence: u64,
        /// Currently active minimum lease fence.
        pub active_lease_fence: u64,
        /// Explicit caller timestamp (no ambient wall clock).
        pub now: TimestampNs,
        /// Explicit grant expiry instant (`now >= expires_at` fails closed).
        pub expires_at: TimestampNs,
        /// Optional deterministic cancellation checkpoint for fault/cancel testing.
        pub cancel_at: Option<RetrievalCancelPoint>,
    }

    /// Explicit finite resource bounds for one incident retrieval operation.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct RetrievalBudget {
        /// Maximum unique objects fetched (1..=[`MAX_RETRIEVAL_OBJECTS`]).
        pub max_objects: usize,
        /// Maximum aggregate bytes fetched (1..=[`MAX_RETRIEVAL_BYTES`]).
        pub max_total_bytes: u64,
        /// Maximum nested manifest depth (1..=[`MAX_RETRIEVAL_DEPTH`]).
        pub max_depth: usize,
        /// Maximum backend read/probe operations (1..=[`MAX_RETRIEVAL_BACKEND_OPS`]).
        pub max_backend_ops: u64,
        /// Maximum retries per object on transient/rate-limit failures (0..=[`MAX_RETRIEVAL_RETRIES_PER_OBJECT`]).
        pub max_retries_per_object: u32,
    }

    impl Default for RetrievalBudget {
        fn default() -> Self {
            Self {
                max_objects: MAX_RETRIEVAL_OBJECTS,
                max_total_bytes: MAX_RETRIEVAL_BYTES,
                max_depth: MAX_RETRIEVAL_DEPTH,
                max_backend_ops: MAX_RETRIEVAL_BACKEND_OPS,
                max_retries_per_object: 2,
            }
        }
    }

    /// Declarative encryption-context verification pin (binds FSS-065 manifest without key material).
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct EncryptionContextBinding {
        /// Expected canonical digest of the [`EncryptionContextManifest`].
        pub expected_manifest_digest: ContentDigest,
        /// Expected cipher suite.
        pub expected_suite: CipherSuite,
        /// Expected non-secret key-derivation handle.
        pub expected_key_id: String,
        /// Expected active encryption generation.
        pub expected_generation: Generation,
        /// Supplied immutable manifest to verify against the pins and retrieved leaf objects.
        pub manifest: EncryptionContextManifest,
        /// Optional prior manifest to verify monotonic rotation lineage (`verify_successor_of`).
        pub expected_predecessor: Option<EncryptionContextManifest>,
    }

    /// Immutable incident retrieval and verification request.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct IncidentRetrievalRequest {
        /// Durable request format version (must equal [`INCIDENT_RETRIEVAL_FORMAT_VERSION`]).
        pub format_version: u32,
        /// Stable incident identifier (bounded, secret-free).
        pub incident_id: String,
        /// Idempotent request identifier (bounded, secret-free).
        pub request_id: String,
        /// Content-addressed digest of the top-level incident [`ObjectManifest`] root.
        pub root_digest: ContentDigest,
        /// Optional exact manifest kind pin (refused if fetched manifest kind differs).
        pub expected_manifest_kind: Option<String>,
        /// Explicitly declared child digests that are nested [`ObjectManifest`] roots.
        /// Any child NOT in this set is treated strictly as opaque leaf bytes.
        pub declared_nested_manifests: BTreeSet<ContentDigest>,
        /// Exact ContractBasis digest expected by the caller.
        pub expected_contract_basis_digest: ContentDigest,
        /// Minimum backend publication state required for every object in the closure.
        pub min_publication_state: PublicationState,
        /// Whether to require a witnessed retrievability probe for every verified object.
        pub require_retrievability_witness: bool,
        /// Optional encryption-context manifest binding covering retrieved leaf objects.
        pub encryption_binding: Option<EncryptionContextBinding>,
        /// Explicit resource and retry budget.
        pub budget: RetrievalBudget,
    }

    impl IncidentRetrievalRequest {
        /// Computes the canonical domain-separated digest of this request.
        #[must_use]
        pub fn request_digest(&self) -> ContentDigest {
            let mut enc = CanonicalEncoder::new();
            enc.text(INCIDENT_RETRIEVAL_REQUEST_DOMAIN);
            enc.u32(self.format_version);
            enc.text(&self.incident_id);
            enc.text(&self.request_id);
            enc.digest(self.root_digest);
            match &self.expected_manifest_kind {
                Some(kind) => {
                    enc.bool(true);
                    enc.text(kind);
                }
                None => enc.bool(false),
            }
            enc.u64(self.declared_nested_manifests.len() as u64);
            for nested in &self.declared_nested_manifests {
                enc.digest(*nested);
            }
            enc.digest(self.expected_contract_basis_digest);
            self.min_publication_state.encode_canonical(&mut enc);
            enc.bool(self.require_retrievability_witness);
            match &self.encryption_binding {
                Some(binding) => {
                    enc.bool(true);
                    enc.digest(binding.expected_manifest_digest);
                    enc.text(binding.expected_suite.as_str());
                    enc.text(&binding.expected_key_id);
                    enc.u64(binding.expected_generation.get());
                }
                None => enc.bool(false),
            }
            enc.u64(self.budget.max_objects as u64);
            enc.u64(self.budget.max_total_bytes);
            enc.u64(self.budget.max_depth as u64);
            enc.u64(self.budget.max_backend_ops);
            enc.u32(self.budget.max_retries_per_object);
            ContentDigest::sha256(&enc.finish())
        }
    }

    /// Fetched object payload and metadata returned by an archive backend.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct FetchedObject {
        /// Raw bytes returned by the backend (treated as hostile until re-hashed).
        pub bytes: Vec<u8>,
        /// Backend-reported publication lattice state.
        pub state: PublicationState,
        /// Readable replica count reported by backend.
        pub readable_copies: u32,
        /// Wire/transfer bytes accounted by backend.
        pub wire_bytes: u64,
    }

    /// Typed backend error returned during incident retrieval.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub enum RetrievalBackendError {
        /// Object does not exist on backend.
        NotFound(ContentDigest),
        /// Object is terminally retired on backend.
        Retired(ContentDigest),
        /// Backend commit is lagging behind visibility at the current logical epoch.
        EventualLagUnavailable {
            /// Lagging digest.
            digest: ContentDigest,
            /// Logical epoch when visible.
            visible_at_epoch: u64,
            /// Current logical epoch.
            current_epoch: u64,
        },
        /// Retryable transient backend outage before read completed.
        TransientUnavailable {
            /// Target digest.
            digest: ContentDigest,
            /// Bounded diagnostic detail.
            detail: String,
        },
        /// Backend rate-limited the request (429/503).
        RateLimited(ContentDigest),
        /// Backend reported readback corruption / digest mismatch.
        CorruptReadback {
            /// Expected digest.
            expected: ContentDigest,
            /// Observed corrupted digest.
            observed: ContentDigest,
        },
        /// Backend communication lost acknowledgement; outcome is ambiguous.
        LostAcknowledgement(ContentDigest),
        /// Retrievability witness probe failed.
        WitnessFailed {
            /// Target digest.
            digest: ContentDigest,
            /// Bounded diagnostic detail.
            reason: String,
        },
    }

    impl fmt::Display for RetrievalBackendError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::NotFound(d) => write!(f, "backend object not found: {d}"),
                Self::Retired(d) => write!(f, "backend object terminally retired: {d}"),
                Self::EventualLagUnavailable {
                    digest,
                    visible_at_epoch,
                    current_epoch,
                } => write!(
                    f,
                    "eventual consistency lag for {digest}: visible at epoch {visible_at_epoch}, current {current_epoch}"
                ),
                Self::TransientUnavailable { digest, detail } => {
                    write!(f, "transient backend failure for {digest}: {detail}")
                }
                Self::RateLimited(d) => write!(f, "backend rate-limited fetch for {d}"),
                Self::CorruptReadback { expected, observed } => {
                    write!(f, "corrupt readback for {expected}: observed {observed}")
                }
                Self::LostAcknowledgement(d) => {
                    write!(f, "lost acknowledgement retrieving {d}")
                }
                Self::WitnessFailed { digest, reason } => {
                    write!(f, "retrievability witness failed for {digest}: {reason}")
                }
            }
        }
    }

    impl std::error::Error for RetrievalBackendError {}

    /// Abstract pure-Rust archive backend for incident retrieval and retrievability probing.
    pub trait IncidentArchiveBackend {
        /// Fetches raw bytes and lattice state for one content-addressed object.
        fn fetch_object(
            &mut self,
            digest: ContentDigest,
        ) -> Result<FetchedObject, RetrievalBackendError>;

        /// Probes retrievability for one content-addressed object at explicit caller time `now`.
        fn probe_retrievability(
            &mut self,
            digest: ContentDigest,
            now: TimestampNs,
        ) -> Result<RetrievabilityWitness, RetrievalBackendError>;
    }

    /// Deterministic in-memory reference archive backend with explicit per-digest fault injection.
    #[derive(Clone, Debug, Default)]
    pub struct InMemoryArchiveBackend {
        objects: BTreeMap<ContentDigest, (Vec<u8>, PublicationState, u32)>,
        corrupt_readback: BTreeSet<ContentDigest>,
        missing_overrides: BTreeSet<ContentDigest>,
        lag_overrides: BTreeMap<ContentDigest, (u64, u64)>,
        transient_remaining: BTreeMap<ContentDigest, u32>,
        rate_limit_remaining: BTreeMap<ContentDigest, u32>,
        lost_ack_overrides: BTreeSet<ContentDigest>,
        witness_failure_overrides: BTreeMap<ContentDigest, String>,
    }

    impl InMemoryArchiveBackend {
        /// Creates an empty deterministic archive backend.
        #[must_use]
        pub fn new() -> Self {
            Self::default()
        }

        /// Inserts an immutable object at `state` with `readable_copies` replicas.
        pub fn put_object(
            &mut self,
            bytes: &[u8],
            state: PublicationState,
            readable_copies: u32,
        ) -> ContentDigest {
            let digest = ContentDigest::sha256(bytes);
            self.objects
                .insert(digest, (bytes.to_vec(), state, readable_copies));
            digest
        }

        /// Inserts a canonical [`ObjectManifest`] at `state` with `readable_copies` replicas.
        pub fn put_manifest(
            &mut self,
            manifest: &ObjectManifest,
            state: PublicationState,
            readable_copies: u32,
        ) -> ContentDigest {
            self.put_object(&manifest.canonical_bytes(), state, readable_copies)
        }

        /// Updates an object's publication state (e.g., to test `Staged` or `Retired` refusal).
        pub fn set_state(&mut self, digest: ContentDigest, state: PublicationState) {
            if let Some(entry) = self.objects.get_mut(&digest) {
                entry.1 = state;
            }
        }

        /// Injects a 1-bit readback corruption on `fetch_object(digest)`.
        pub fn inject_corrupt_readback(&mut self, digest: ContentDigest) {
            self.corrupt_readback.insert(digest);
        }

        /// Injects a missing-object refusal on `fetch_object(digest)`.
        pub fn inject_missing(&mut self, digest: ContentDigest) {
            self.missing_overrides.insert(digest);
        }

        /// Injects eventual-consistency lag (`visible_at_epoch > current_epoch`).
        pub fn inject_eventual_lag(
            &mut self,
            digest: ContentDigest,
            visible_at_epoch: u64,
            current_epoch: u64,
        ) {
            self.lag_overrides
                .insert(digest, (visible_at_epoch, current_epoch));
        }

        /// Injects `count` transient failures before succeeding on the `(count + 1)`-th attempt.
        pub fn inject_transient_failures(&mut self, digest: ContentDigest, count: u32) {
            self.transient_remaining.insert(digest, count);
        }

        /// Injects `count` rate-limit responses before succeeding.
        pub fn inject_rate_limits(&mut self, digest: ContentDigest, count: u32) {
            self.rate_limit_remaining.insert(digest, count);
        }

        /// Injects an ambiguous lost acknowledgement on `fetch_object(digest)`.
        pub fn inject_lost_ack(&mut self, digest: ContentDigest) {
            self.lost_ack_overrides.insert(digest);
        }

        /// Injects a retrievability witness failure on `probe_retrievability(digest)`.
        pub fn inject_witness_failure(&mut self, digest: ContentDigest, reason: impl Into<String>) {
            self.witness_failure_overrides.insert(digest, reason.into());
        }
    }

    impl IncidentArchiveBackend for InMemoryArchiveBackend {
        fn fetch_object(
            &mut self,
            digest: ContentDigest,
        ) -> Result<FetchedObject, RetrievalBackendError> {
            if self.missing_overrides.contains(&digest) {
                return Err(RetrievalBackendError::NotFound(digest));
            }
            if let Some(&(visible_at_epoch, current_epoch)) = self.lag_overrides.get(&digest) {
                return Err(RetrievalBackendError::EventualLagUnavailable {
                    digest,
                    visible_at_epoch,
                    current_epoch,
                });
            }
            if self.lost_ack_overrides.contains(&digest) {
                return Err(RetrievalBackendError::LostAcknowledgement(digest));
            }
            if let Some(rem) = self.transient_remaining.get_mut(&digest)
                && *rem > 0
            {
                *rem -= 1;
                return Err(RetrievalBackendError::TransientUnavailable {
                    digest,
                    detail: "injected transient archive outage".to_owned(),
                });
            }
            if let Some(rem) = self.rate_limit_remaining.get_mut(&digest)
                && *rem > 0
            {
                *rem -= 1;
                return Err(RetrievalBackendError::RateLimited(digest));
            }
            let Some((bytes, state, copies)) = self.objects.get(&digest) else {
                return Err(RetrievalBackendError::NotFound(digest));
            };
            if *state == PublicationState::Retired {
                return Err(RetrievalBackendError::Retired(digest));
            }
            let mut out = bytes.clone();
            if self.corrupt_readback.contains(&digest) {
                if let Some(first) = out.first_mut() {
                    *first ^= 0x01;
                } else {
                    out.push(0xff);
                }
            }
            let wire_bytes = out.len() as u64;
            Ok(FetchedObject {
                bytes: out,
                state: *state,
                readable_copies: *copies,
                wire_bytes,
            })
        }

        fn probe_retrievability(
            &mut self,
            digest: ContentDigest,
            now: TimestampNs,
        ) -> Result<RetrievabilityWitness, RetrievalBackendError> {
            if let Some(reason) = self.witness_failure_overrides.get(&digest) {
                return Err(RetrievalBackendError::WitnessFailed {
                    digest,
                    reason: reason.clone(),
                });
            }
            let Some((bytes, state, copies)) = self.objects.get(&digest) else {
                return Err(RetrievalBackendError::WitnessFailed {
                    digest,
                    reason: "object absent during witness probe".to_owned(),
                });
            };
            if *state == PublicationState::Retired
                || state.rank() < PublicationState::Visible.rank()
            {
                return Err(RetrievalBackendError::WitnessFailed {
                    digest,
                    reason: format!("object state {} not retrievable", state.as_str()),
                });
            }
            if ContentDigest::sha256(bytes) != digest {
                return Err(RetrievalBackendError::WitnessFailed {
                    digest,
                    reason: "stored payload re-hash mismatch".to_owned(),
                });
            }
            Ok(RetrievabilityWitness {
                digest,
                state: *state,
                readable_copies: (*copies).max(1),
                probed_at: now,
            })
        }
    }

    /// Content-addressed key prefix used by [`SimulatorArchiveBackend`].
    pub fn simulator_object_key(digest: ContentDigest) -> String {
        format!("incident-archive/{}", digest.to_text())
    }

    /// Live adapter coupling [`IncidentArchiveBackend`] directly to [`RemoteProviderSimulator`] (`FSS-132`).
    pub struct SimulatorArchiveBackend<'a> {
        sim: &'a mut RemoteProviderSimulator,
    }

    impl<'a> SimulatorArchiveBackend<'a> {
        /// Wraps a configured [`RemoteProviderSimulator`].
        pub fn new(sim: &'a mut RemoteProviderSimulator) -> Self {
            Self { sim }
        }

        /// Stages `bytes` into both the simulator's keyspace and provider lattice up to `target_state`.
        pub fn seed_object(
            sim: &mut RemoteProviderSimulator,
            bytes: &[u8],
            target_state: PublicationState,
        ) -> Result<ContentDigest, String> {
            let digest = sim.stage(bytes).map_err(|e| e.to_string())?;
            let ladder = [
                PublicationState::Visible,
                PublicationState::Durable,
                PublicationState::Replicated,
                PublicationState::Protected,
            ];
            for step in ladder {
                if step.rank() <= target_state.rank() {
                    let current = sim.state(digest).map_err(|e| e.to_string())?;
                    if current.rank() < step.rank() {
                        sim.advance(digest, step).map_err(|e| e.to_string())?;
                    }
                }
            }
            let key = simulator_object_key(digest);
            match sim.put_object_conditional(&key, bytes, ConditionalPrecondition::IfNoneMatchAny) {
                Ok(_) => Ok(digest),
                Err(RemoteObjectError::PreconditionFailed { .. }) => Ok(digest),
                Err(err) => Err(err.to_string()),
            }
        }
    }

    impl IncidentArchiveBackend for SimulatorArchiveBackend<'_> {
        fn fetch_object(
            &mut self,
            digest: ContentDigest,
        ) -> Result<FetchedObject, RetrievalBackendError> {
            let state = match self.sim.state(digest) {
                Ok(PublicationState::Retired) => {
                    return Err(RetrievalBackendError::Retired(digest));
                }
                Ok(st) => st,
                Err(ProviderError::UnknownObject(_)) => {
                    return Err(RetrievalBackendError::NotFound(digest));
                }
                Err(err) => {
                    return Err(RetrievalBackendError::TransientUnavailable {
                        digest,
                        detail: err.to_string(),
                    });
                }
            };
            let key = simulator_object_key(digest);
            match self.sim.get_object_verified(&key) {
                Ok((head, bytes)) => Ok(FetchedObject {
                    wire_bytes: head.size_bytes,
                    bytes,
                    state,
                    readable_copies: if state.rank() >= PublicationState::Replicated.rank() {
                        2
                    } else {
                        1
                    },
                }),
                Err(RemoteObjectError::NotFound { .. }) => {
                    Err(RetrievalBackendError::NotFound(digest))
                }
                Err(RemoteObjectError::EventualLagUnavailable {
                    visible_at_epoch,
                    current_epoch,
                    ..
                }) => Err(RetrievalBackendError::EventualLagUnavailable {
                    digest,
                    visible_at_epoch,
                    current_epoch,
                }),
                Err(RemoteObjectError::DigestMismatch { expected, observed }) => {
                    Err(RetrievalBackendError::CorruptReadback { expected, observed })
                }
                Err(RemoteObjectError::RateLimited { .. }) => {
                    Err(RetrievalBackendError::RateLimited(digest))
                }
                Err(RemoteObjectError::LostAcknowledgement { .. }) => {
                    Err(RetrievalBackendError::LostAcknowledgement(digest))
                }
                Err(RemoteObjectError::TransientUnavailable { detail, .. }) => {
                    Err(RetrievalBackendError::TransientUnavailable { digest, detail })
                }
                Err(other) => Err(RetrievalBackendError::TransientUnavailable {
                    digest,
                    detail: other.to_string(),
                }),
            }
        }

        fn probe_retrievability(
            &mut self,
            digest: ContentDigest,
            now: TimestampNs,
        ) -> Result<RetrievabilityWitness, RetrievalBackendError> {
            self.sim.verify_retrievable(digest, now).map_err(|err| {
                RetrievalBackendError::WitnessFailed {
                    digest,
                    reason: err.to_string(),
                }
            })
        }
    }

    /// Operation and resource cost accounting for one incident retrieval.
    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub struct RetrievalCostRow {
        /// Total backend fetch + probe calls executed.
        pub backend_ops: u64,
        /// Retries performed on retryable transient/rate-limit faults.
        pub retries_performed: u64,
        /// Unique objects verified and retained in target custody.
        pub objects_verified: u64,
        /// Duplicate DAG edges deduplicated without redundant backend fetches.
        pub objects_reused_dedup: u64,
        /// Cumulative raw wire bytes received from backend.
        pub bytes_fetched: u64,
        /// Cumulative payload bytes cryptographically verified.
        pub bytes_verified: u64,
        /// Number of retrievability witness probes verified.
        pub witnesses_verified: u64,
    }

    impl RetrievalCostRow {
        fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
            enc.u64(self.backend_ops);
            enc.u64(self.retries_performed);
            enc.u64(self.objects_verified);
            enc.u64(self.objects_reused_dedup);
            enc.u64(self.bytes_fetched);
            enc.u64(self.bytes_verified);
            enc.u64(self.witnesses_verified);
        }
    }

    /// Per-object verification record preserved inside [`IncidentRetrievalReceipt`].
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct VerifiedObjectRecord {
        /// Verified SHA-256 content identity.
        pub digest: ContentDigest,
        /// Exact payload length in bytes.
        pub byte_len: u64,
        /// Whether this object is a manifest node (`true`) or opaque leaf/metadata (`false`).
        pub is_manifest: bool,
        /// Backend publication state observed during retrieval.
        pub observed_state: PublicationState,
        /// Readable replicas observed during retrieval/probing.
        pub readable_copies: u32,
    }

    /// Sealed, tamper-evident incident retrieval and verification receipt (`FSS-068`).
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct IncidentRetrievalReceipt {
        /// Format version ([`INCIDENT_RETRIEVAL_FORMAT_VERSION`]).
        pub format_version: u32,
        /// Stable incident identifier.
        pub incident_id: String,
        /// Idempotent request identifier.
        pub request_id: String,
        /// Canonical digest of the governing [`IncidentRetrievalRequest`].
        pub request_digest: ContentDigest,
        /// Top-level incident manifest root digest.
        pub root_digest: ContentDigest,
        /// Acting principal label.
        pub principal: String,
        /// Evaluated privacy projection class.
        pub privacy_projection: PrivacyRetrievalClass,
        /// Governing ContractBasis digest.
        pub contract_basis_digest: ContentDigest,
        /// Pinned authority generation.
        pub authority_generation: u64,
        /// Pinned lease fence.
        pub lease_fence: u64,
        /// Explicit evaluation timestamp.
        pub evaluated_at: TimestampNs,
        /// Distinct non-collapsed terminal state.
        pub state: IncidentRetrievalState,
        /// Ordered transition trace recorded during execution.
        pub transitions: Vec<String>,
        /// Stable typed error code on any non-`Verified` outcome.
        pub error_code: Option<String>,
        /// Secret-free diagnostic detail.
        pub detail: String,
        /// Verified encryption-context manifest digest (if binding requested).
        pub encryption_manifest_digest: Option<ContentDigest>,
        /// Verified encryption generation (if binding requested).
        pub encryption_generation: Option<u64>,
        /// Canonically ordered verified objects retained in target custody.
        pub verified_objects: Vec<VerifiedObjectRecord>,
        /// Object digests missing or retired on backend.
        pub missing_objects: Vec<ContentDigest>,
        /// Object digests quarantined due to corruption/mismatch/cycle.
        pub corrupt_objects: Vec<ContentDigest>,
        /// Object digests unavailable due to eventual lag or lost acknowledgement.
        pub lagging_objects: Vec<ContentDigest>,
        /// Retrievability witnesses gathered during verification.
        pub witnesses: Vec<RetrievabilityWitness>,
        /// True ONLY when top-level root manifest was published root-last into target custody.
        pub root_published: bool,
        /// Canonical closure digest over all verified objects (`Some` iff `state == Verified`).
        pub closure_digest: Option<ContentDigest>,
        /// Accumulated backend, retry, object, and byte cost row.
        pub cost: RetrievalCostRow,
        /// Typed recovery class.
        pub recovery_class: RetrievalRecoveryClass,
        /// Whether retrying with identical inputs is safe.
        pub safe_retry: bool,
        /// Secret-free operator remediation guidance.
        pub remediation: String,
        /// Explicit non-authority marker: incident retrieval never grants effect authority.
        pub grants_effect_authority: bool,
        /// Explicit non-authority marker: incident retrieval never mutates canonical ledger.
        pub can_mutate_canonical_ledger: bool,
        /// Explicit non-authority marker: incident retrieval never certifies physical absence.
        pub certifies_physical_absence: bool,
        /// Canonical SHA-256 digest sealing every field above.
        pub receipt_digest: ContentDigest,
    }

    impl IncidentRetrievalReceipt {
        /// Recomputes the canonical SHA-256 receipt digest over all fields except `receipt_digest`.
        #[must_use]
        pub fn compute_digest(&self) -> ContentDigest {
            let mut enc = CanonicalEncoder::new();
            enc.text(INCIDENT_RETRIEVAL_RECEIPT_DOMAIN);
            enc.u32(self.format_version);
            enc.text(&self.incident_id);
            enc.text(&self.request_id);
            enc.digest(self.request_digest);
            enc.digest(self.root_digest);
            enc.text(&self.principal);
            enc.u8(self.privacy_projection.tag());
            enc.digest(self.contract_basis_digest);
            enc.u64(self.authority_generation);
            enc.u64(self.lease_fence);
            enc.i128(self.evaluated_at.0);
            enc.u8(self.state.tag());
            enc.u64(self.transitions.len() as u64);
            for tr in &self.transitions {
                enc.text(tr);
            }
            match &self.error_code {
                Some(code) => {
                    enc.bool(true);
                    enc.text(code);
                }
                None => enc.bool(false),
            }
            enc.text(&self.detail);
            match self.encryption_manifest_digest {
                Some(d) => {
                    enc.bool(true);
                    enc.digest(d);
                }
                None => enc.bool(false),
            }
            match self.encryption_generation {
                Some(g) => {
                    enc.bool(true);
                    enc.u64(g);
                }
                None => enc.bool(false),
            }
            enc.u64(self.verified_objects.len() as u64);
            for rec in &self.verified_objects {
                enc.digest(rec.digest);
                enc.u64(rec.byte_len);
                enc.bool(rec.is_manifest);
                rec.observed_state.encode_canonical(&mut enc);
                enc.u32(rec.readable_copies);
            }
            enc.u64(self.missing_objects.len() as u64);
            for d in &self.missing_objects {
                enc.digest(*d);
            }
            enc.u64(self.corrupt_objects.len() as u64);
            for d in &self.corrupt_objects {
                enc.digest(*d);
            }
            enc.u64(self.lagging_objects.len() as u64);
            for d in &self.lagging_objects {
                enc.digest(*d);
            }
            enc.u64(self.witnesses.len() as u64);
            for w in &self.witnesses {
                enc.digest(w.digest);
                w.state.encode_canonical(&mut enc);
                enc.u32(w.readable_copies);
                enc.i128(w.probed_at.0);
            }
            enc.bool(self.root_published);
            match self.closure_digest {
                Some(d) => {
                    enc.bool(true);
                    enc.digest(d);
                }
                None => enc.bool(false),
            }
            self.cost.encode_canonical(&mut enc);
            enc.u8(self.recovery_class.tag());
            enc.bool(self.safe_retry);
            enc.text(&self.remediation);
            enc.bool(self.grants_effect_authority);
            enc.bool(self.can_mutate_canonical_ledger);
            enc.bool(self.certifies_physical_absence);
            ContentDigest::sha256(&enc.finish())
        }

        /// Emits a bounded, secret-free JSON-lines record for structured E2E & proof logs.
        #[must_use]
        pub fn to_jsonl_line(&self, scenario: &str, seed: u64, repro_cmd: &str) -> String {
            let err_json = match &self.error_code {
                Some(c) => format!("\"{}\"", json_escape(c)),
                None => "null".to_owned(),
            };
            let closure_json = match self.closure_digest {
                Some(d) => format!("\"{d}\""),
                None => "null".to_owned(),
            };
            format!(
                concat!(
                    "{{\"schema\":\"{}\",\"bead\":\"fss-x4a.13.8\",\"ref\":\"FSS-068\",",
                    "\"scenario\":\"{}\",\"seed\":{},\"incident_id\":\"{}\",\"request_id\":\"{}\",",
                    "\"root_digest\":\"{}\",\"principal\":\"{}\",\"privacy\":\"{}\",",
                    "\"contract_basis\":\"{}\",\"authority_generation\":{},\"lease_fence\":{},",
                    "\"state\":\"{}\",\"root_published\":{},\"error_code\":{},",
                    "\"verified_count\":{},\"missing_count\":{},\"corrupt_count\":{},\"lagging_count\":{},",
                    "\"witness_count\":{},\"cost\":{{\"backend_ops\":{},\"retries\":{},",
                    "\"objects_verified\":{},\"objects_reused_dedup\":{},\"bytes_fetched\":{},",
                    "\"bytes_verified\":{},\"witnesses_verified\":{}}},",
                    "\"recovery_class\":\"{}\",\"safe_retry\":{},\"closure_digest\":{},",
                    "\"receipt_digest\":\"{}\",\"grants_effect_authority\":{},",
                    "\"can_mutate_canonical_ledger\":{},\"certifies_physical_absence\":{},",
                    "\"repro\":\"{}\"}}"
                ),
                INCIDENT_RETRIEVAL_RECEIPT_DOMAIN,
                json_escape(scenario),
                seed,
                json_escape(&self.incident_id),
                json_escape(&self.request_id),
                self.root_digest,
                json_escape(&self.principal),
                self.privacy_projection.as_str(),
                self.contract_basis_digest,
                self.authority_generation,
                self.lease_fence,
                self.state.as_str(),
                self.root_published,
                err_json,
                self.verified_objects.len(),
                self.missing_objects.len(),
                self.corrupt_objects.len(),
                self.lagging_objects.len(),
                self.witnesses.len(),
                self.cost.backend_ops,
                self.cost.retries_performed,
                self.cost.objects_verified,
                self.cost.objects_reused_dedup,
                self.cost.bytes_fetched,
                self.cost.bytes_verified,
                self.cost.witnesses_verified,
                self.recovery_class.as_str(),
                self.safe_retry,
                closure_json,
                self.receipt_digest,
                self.grants_effect_authority,
                self.can_mutate_canonical_ledger,
                self.certifies_physical_absence,
                json_escape(repro_cmd),
            )
        }
    }

    /// Standalone verification failure returned by [`verify_retrieval_receipt`].
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct RetrievalVerificationError {
        /// Stable diagnostic code.
        pub code: &'static str,
        /// Secret-free diagnostic explanation.
        pub detail: String,
    }

    impl fmt::Display for RetrievalVerificationError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }

    impl std::error::Error for RetrievalVerificationError {}

    /// Checks for common credential/secret patterns so secrets never enter requests or logs.
    #[must_use]
    pub fn contains_secret_or_credential_pattern(text: &str) -> bool {
        let lower = text.to_ascii_lowercase();
        if lower.contains("-----begin ") && lower.contains("private key-----") {
            return true;
        }
        for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
            if text.contains(prefix) {
                return true;
            }
        }
        for scheme in [
            "rtsp://",
            "rtsps://",
            "http://",
            "https://",
            "postgres://",
            "mysql://",
        ] {
            if let Some(idx) = lower.find(scheme) {
                let after = &lower[idx + scheme.len()..];
                let authority_end = after.find('/').unwrap_or(after.len());
                let authority = &after[..authority_end];
                if let Some(at_pos) = authority.find('@')
                    && authority[..at_pos].contains(':')
                {
                    return true;
                }
            }
        }
        for marker in [
            "password=",
            "password:",
            "secret=",
            "secret:",
            "apikey=",
            "apikey:",
            "bearer ",
            "token=",
            "token:",
        ] {
            if lower.contains(marker) {
                return true;
            }
        }
        false
    }

    fn redact_if_secret(value: &str) -> String {
        if contains_secret_or_credential_pattern(value) {
            "<redacted:secret_rejected>".to_owned()
        } else {
            value.to_owned()
        }
    }

    fn valid_label(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= MAX_RETRIEVAL_LABEL_BYTES
            && value.bytes().all(|b| (32..=126).contains(&b))
    }

    fn json_escape(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        for ch in input.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {}
                c => out.push(c),
            }
        }
        out
    }

    /// Computes the canonical SHA-256 closure digest over a verified root, object records,
    /// retrievability witnesses, and optional encryption-context manifest binding.
    #[must_use]
    pub fn compute_closure_digest(
        root: ContentDigest,
        records: &[VerifiedObjectRecord],
        witnesses: &[RetrievabilityWitness],
        encryption_digest: Option<ContentDigest>,
    ) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(INCIDENT_RETRIEVAL_CLOSURE_DOMAIN);
        enc.digest(root);
        enc.u64(records.len() as u64);
        for rec in records {
            enc.digest(rec.digest);
            enc.u64(rec.byte_len);
            enc.bool(rec.is_manifest);
        }
        enc.u64(witnesses.len() as u64);
        for w in witnesses {
            enc.digest(w.digest);
            w.state.encode_canonical(&mut enc);
            enc.u32(w.readable_copies);
        }
        match encryption_digest {
            Some(d) => {
                enc.bool(true);
                enc.digest(d);
            }
            None => enc.bool(false),
        }
        ContentDigest::sha256(&enc.finish())
    }

    #[allow(clippy::too_many_arguments)]
    fn build_receipt(
        request: &IncidentRetrievalRequest,
        authority: &IncidentRetrievalAuthority,
        state: IncidentRetrievalState,
        transitions: Vec<String>,
        error_code: Option<&'static str>,
        detail: impl Into<String>,
        encryption_manifest_digest: Option<ContentDigest>,
        encryption_generation: Option<u64>,
        mut verified_objects: Vec<VerifiedObjectRecord>,
        mut missing_objects: Vec<ContentDigest>,
        mut corrupt_objects: Vec<ContentDigest>,
        mut lagging_objects: Vec<ContentDigest>,
        mut witnesses: Vec<RetrievabilityWitness>,
        root_published: bool,
        closure_digest: Option<ContentDigest>,
        cost: RetrievalCostRow,
        recovery_class: RetrievalRecoveryClass,
        safe_retry: bool,
        remediation: impl Into<String>,
    ) -> IncidentRetrievalReceipt {
        verified_objects.sort_by_key(|r| r.digest);
        missing_objects.sort_unstable();
        missing_objects.dedup();
        corrupt_objects.sort_unstable();
        corrupt_objects.dedup();
        lagging_objects.sort_unstable();
        lagging_objects.dedup();
        witnesses.sort_by_key(|w| w.digest);

        let mut receipt = IncidentRetrievalReceipt {
            format_version: INCIDENT_RETRIEVAL_FORMAT_VERSION,
            incident_id: redact_if_secret(&request.incident_id),
            request_id: redact_if_secret(&request.request_id),
            request_digest: request.request_digest(),
            root_digest: request.root_digest,
            principal: redact_if_secret(&authority.principal),
            privacy_projection: authority.privacy_projection,
            contract_basis_digest: authority.contract_basis_digest,
            authority_generation: authority.expected_authority_generation,
            lease_fence: authority.lease_fence,
            evaluated_at: authority.now,
            state,
            transitions,
            error_code: error_code.map(ToOwned::to_owned),
            detail: detail.into(),
            encryption_manifest_digest,
            encryption_generation,
            verified_objects,
            missing_objects,
            corrupt_objects,
            lagging_objects,
            witnesses,
            root_published,
            closure_digest,
            cost,
            recovery_class,
            safe_retry,
            remediation: remediation.into(),
            grants_effect_authority: false,
            can_mutate_canonical_ledger: false,
            certifies_physical_absence: false,
            receipt_digest: ContentDigest::sha256(b"unsealed-incident-retrieval-receipt"),
        };
        receipt.receipt_digest = receipt.compute_digest();
        receipt
    }

    type PreconditionFailure = (
        &'static str,
        RetrievalRecoveryClass,
        bool,
        String,
        &'static str,
    );
    type PreconditionOutcome = Result<Option<(ContentDigest, u64)>, PreconditionFailure>;

    fn validate_preconditions(
        request: &IncidentRetrievalRequest,
        authority: &IncidentRetrievalAuthority,
    ) -> PreconditionOutcome {
        // 0. Secret/credential hygiene before any processing.
        if contains_secret_or_credential_pattern(&request.incident_id)
            || contains_secret_or_credential_pattern(&request.request_id)
            || contains_secret_or_credential_pattern(&authority.principal)
            || contains_secret_or_credential_pattern(&authority.capability)
            || request
                .expected_manifest_kind
                .as_deref()
                .is_some_and(contains_secret_or_credential_pattern)
            || request.encryption_binding.as_ref().is_some_and(|b| {
                contains_secret_or_credential_pattern(&b.expected_key_id)
                    || contains_secret_or_credential_pattern(&b.manifest.key_id)
            })
        {
            return Err((
                ERR_SECRET,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                "secret or credential pattern rejected in incident retrieval inputs".to_owned(),
                "remove credentials or secret material from identifiers and re-issue request",
            ));
        }

        // 1. Format & bounded input validation.
        if request.format_version != INCIDENT_RETRIEVAL_FORMAT_VERSION {
            return Err((
                ERR_INPUT,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                format!(
                    "unsupported format_version {} (expected {INCIDENT_RETRIEVAL_FORMAT_VERSION})",
                    request.format_version
                ),
                "upgrade or regenerate request under format_version 1",
            ));
        }
        if !valid_label(&request.incident_id) || !valid_label(&request.request_id) {
            return Err((
                ERR_INPUT,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                "incident_id and request_id must be non-empty bounded printable ASCII".to_owned(),
                "supply valid non-empty incident_id and request_id labels",
            ));
        }
        if let Some(kind) = &request.expected_manifest_kind
            && !valid_label(kind)
        {
            return Err((
                ERR_INPUT,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                "expected_manifest_kind must be non-empty bounded printable ASCII".to_owned(),
                "supply a valid manifest kind pin or omit expected_manifest_kind",
            ));
        }
        if request.min_publication_state == PublicationState::Retired
            || request.min_publication_state.rank() < PublicationState::Visible.rank()
        {
            return Err((
                ERR_INPUT,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                format!(
                    "min_publication_state {} must be at least visible and never retired",
                    request.min_publication_state.as_str()
                ),
                "pin min_publication_state to visible, durable, replicated, or protected",
            ));
        }
        let b = request.budget;
        if b.max_objects == 0
            || b.max_objects > MAX_RETRIEVAL_OBJECTS
            || b.max_total_bytes == 0
            || b.max_total_bytes > MAX_RETRIEVAL_BYTES
            || b.max_depth == 0
            || b.max_depth > MAX_RETRIEVAL_DEPTH
            || b.max_backend_ops == 0
            || b.max_backend_ops > MAX_RETRIEVAL_BACKEND_OPS
            || b.max_retries_per_object > MAX_RETRIEVAL_RETRIES_PER_OBJECT
        {
            return Err((
                ERR_INPUT,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                "retrieval budget exceeds hard ceilings or declares zero limit".to_owned(),
                "set positive retrieval limits within MAX_RETRIEVAL_* bounds",
            ));
        }

        // 2. Explicit authority, capability, privacy projection, expiry, fence, generation, and basis.
        if !valid_label(&authority.principal) {
            return Err((
                ERR_AUTHORITY,
                RetrievalRecoveryClass::RebaseAuthority,
                false,
                "acting principal is empty or malformed".to_owned(),
                "supply a valid authenticated principal identity",
            ));
        }
        if !authority.capability_active || authority.capability != CAP_INCIDENT_RETRIEVE {
            return Err((
                ERR_AUTHORITY,
                RetrievalRecoveryClass::RebaseAuthority,
                false,
                "retrieval capability missing, mismatched, or revoked".to_owned(),
                "acquire an active CAP-INCIDENT-RETRIEVE-001 grant before retrying",
            ));
        }
        if authority.privacy_projection == PrivacyRetrievalClass::Denied {
            return Err((
                ERR_PRIVACY,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                "privacy projection denied incident retrieval".to_owned(),
                "obtain an authorized privacy projection grant for this incident scope",
            ));
        }
        if authority.now.0 >= authority.expires_at.0 {
            return Err((
                ERR_EXPIRED,
                RetrievalRecoveryClass::RebaseAuthority,
                false,
                format!(
                    "retrieval authority expired at {} (now={})",
                    authority.expires_at.0, authority.now.0
                ),
                "renew time-bounded retrieval authority and retry",
            ));
        }
        if authority.contract_basis_digest != request.expected_contract_basis_digest {
            return Err((
                ERR_BASIS_DRIFT,
                RetrievalRecoveryClass::RebaseAuthority,
                false,
                "contract basis digest differs between request and active authority".to_owned(),
                "re-orient against current ContractBasis before retrieving incident closure",
            ));
        }
        if authority.expected_authority_generation == 0
            || authority.expected_authority_generation != authority.active_authority_generation
        {
            return Err((
                ERR_STALE_GEN,
                RetrievalRecoveryClass::RebaseAuthority,
                false,
                format!(
                    "stale authority generation: expected {}, active {}",
                    authority.expected_authority_generation, authority.active_authority_generation
                ),
                "refresh retrieval request against active authority generation",
            ));
        }
        if authority.lease_fence < authority.active_lease_fence {
            return Err((
                ERR_STALE_GEN,
                RetrievalRecoveryClass::RebaseAuthority,
                false,
                format!(
                    "stale lease fence {} < active {}",
                    authority.lease_fence, authority.active_lease_fence
                ),
                "acquire current lease fence before retrying retrieval",
            ));
        }

        // 3. Optional encryption-context manifest validation (FSS-065).
        if let Some(binding) = &request.encryption_binding {
            let computed = binding.manifest.digest();
            if computed != binding.expected_manifest_digest {
                return Err((
                    ERR_ENCRYPTION,
                    RetrievalRecoveryClass::OperatorActionRequired,
                    false,
                    "encryption-context manifest digest mismatch".to_owned(),
                    "supply the exact immutable encryption-context manifest matching the pinned digest",
                ));
            }
            if binding.manifest.suite != binding.expected_suite
                || binding.manifest.key_id != binding.expected_key_id
                || binding.manifest.generation != binding.expected_generation
            {
                return Err((
                    ERR_ENCRYPTION,
                    RetrievalRecoveryClass::RebaseAuthority,
                    false,
                    "encryption-context suite, key_id, or generation does not match pinned expectation"
                        .to_owned(),
                    "re-pin retrieval to the current encryption-context generation",
                ));
            }
            if let Some(prior) = &binding.expected_predecessor
                && binding.manifest.verify_successor_of(prior).is_err()
            {
                return Err((
                    ERR_ENCRYPTION,
                    RetrievalRecoveryClass::OperatorActionRequired,
                    false,
                    "encryption-context rotation chain verification failed".to_owned(),
                    "verify predecessor digest and strictly advancing encryption generation",
                ));
            }
            return Ok(Some((computed, binding.manifest.generation.get())));
        }

        Ok(None)
    }

    fn fetch_with_bounded_retries(
        backend: &mut dyn IncidentArchiveBackend,
        digest: ContentDigest,
        budget: RetrievalBudget,
        cost: &mut RetrievalCostRow,
    ) -> Result<
        FetchedObject,
        (
            &'static str,
            IncidentRetrievalState,
            RetrievalRecoveryClass,
            bool,
            String,
            &'static str,
        ),
    > {
        let mut attempts: u32 = 0;
        loop {
            if cost.backend_ops >= budget.max_backend_ops {
                return Err((
                    ERR_BUDGET,
                    IncidentRetrievalState::PartialPreserved,
                    RetrievalRecoveryClass::RetryWithHigherBudget,
                    true,
                    format!(
                        "backend operation budget exhausted ({}) fetching {digest}",
                        budget.max_backend_ops
                    ),
                    "retry retrieval with a larger max_backend_ops budget",
                ));
            }
            cost.backend_ops = cost.backend_ops.saturating_add(1);
            match backend.fetch_object(digest) {
                Ok(obj) => {
                    cost.bytes_fetched = cost.bytes_fetched.saturating_add(obj.wire_bytes);
                    return Ok(obj);
                }
                Err(RetrievalBackendError::TransientUnavailable { detail, .. }) => {
                    if attempts < budget.max_retries_per_object {
                        attempts += 1;
                        cost.retries_performed = cost.retries_performed.saturating_add(1);
                        continue;
                    }
                    return Err((
                        ERR_INDETERMINATE,
                        IncidentRetrievalState::Indeterminate,
                        RetrievalRecoveryClass::BackoffAndRetry,
                        true,
                        format!("transient outage persisted after {attempts} retries: {detail}"),
                        "retry after archive backend recovers; no root manifest was published",
                    ));
                }
                Err(RetrievalBackendError::RateLimited(_)) => {
                    if attempts < budget.max_retries_per_object {
                        attempts += 1;
                        cost.retries_performed = cost.retries_performed.saturating_add(1);
                        continue;
                    }
                    return Err((
                        ERR_INDETERMINATE,
                        IncidentRetrievalState::Indeterminate,
                        RetrievalRecoveryClass::BackoffAndRetry,
                        true,
                        format!(
                            "backend rate limit persisted after {attempts} retries for {digest}"
                        ),
                        "back off and retry incident retrieval",
                    ));
                }
                Err(RetrievalBackendError::EventualLagUnavailable {
                    visible_at_epoch,
                    current_epoch,
                    ..
                }) => {
                    return Err((
                        ERR_INDETERMINATE,
                        IncidentRetrievalState::Indeterminate,
                        RetrievalRecoveryClass::ReconcileEventualLag,
                        true,
                        format!(
                            "eventual consistency lag for {digest}: visible at epoch {visible_at_epoch}, current {current_epoch}"
                        ),
                        "wait for replica visibility epoch to converge and retry retrieval",
                    ));
                }
                Err(RetrievalBackendError::LostAcknowledgement(_)) => {
                    return Err((
                        ERR_INDETERMINATE,
                        IncidentRetrievalState::Indeterminate,
                        RetrievalRecoveryClass::ReconcileEventualLag,
                        true,
                        format!("lost acknowledgement while retrieving {digest}"),
                        "reconcile archive backend state and retry read-only retrieval",
                    ));
                }
                Err(RetrievalBackendError::NotFound(_)) => {
                    return Err((
                        ERR_MISSING,
                        IncidentRetrievalState::PartialPreserved,
                        RetrievalRecoveryClass::OperatorActionRequired,
                        false,
                        format!("required object {digest} not found in archive backend"),
                        "restore missing object from replica/repair symbols before retrying",
                    ));
                }
                Err(RetrievalBackendError::Retired(_)) => {
                    return Err((
                        ERR_MISSING,
                        IncidentRetrievalState::PartialPreserved,
                        RetrievalRecoveryClass::OperatorActionRequired,
                        false,
                        format!("required object {digest} is terminally retired"),
                        "incident object was retired; inspect deletion closure and legal-hold ledger",
                    ));
                }
                Err(RetrievalBackendError::CorruptReadback { expected, observed }) => {
                    return Err((
                        ERR_CORRUPT,
                        IncidentRetrievalState::QuarantinedCorrupt,
                        RetrievalRecoveryClass::QuarantineAndRepair,
                        false,
                        format!(
                            "backend readback corruption: expected {expected}, observed {observed}"
                        ),
                        "quarantine corrupt replica and retrieve from healthy replica or RaptorQ repair",
                    ));
                }
                Err(RetrievalBackendError::WitnessFailed { reason, .. }) => {
                    return Err((
                        ERR_WITNESS,
                        IncidentRetrievalState::Indeterminate,
                        RetrievalRecoveryClass::QuarantineAndRepair,
                        false,
                        format!("retrievability witness failure: {reason}"),
                        "inspect backend retrievability probe failure before trusting archive replica",
                    ));
                }
            }
        }
    }

    /// Executes deterministic incident retrieval and verification from `backend` into `target_store`.
    ///
    /// Guarantees strict child-first / root-last custody: `target_store` receives published
    /// manifests ONLY when every object in the declared incident closure passes digest,
    /// durability, optional encryption-context, and optional retrievability-witness checks.
    pub fn retrieve_and_verify_incident(
        request: &IncidentRetrievalRequest,
        authority: &IncidentRetrievalAuthority,
        backend: &mut dyn IncidentArchiveBackend,
        target_store: &mut InMemoryObjectStore,
    ) -> IncidentRetrievalReceipt {
        let mut transitions = vec!["planned".to_owned()];
        let mut cost = RetrievalCostRow::default();

        let enc_meta = match validate_preconditions(request, authority) {
            Ok(meta) => meta,
            Err((code, recovery, safe_retry, detail, remediation)) => {
                transitions.push("refused".to_owned());
                return build_receipt(
                    request,
                    authority,
                    IncidentRetrievalState::Refused,
                    transitions,
                    Some(code),
                    detail,
                    None,
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    false,
                    None,
                    cost,
                    recovery,
                    safe_retry,
                    remediation,
                );
            }
        };
        let enc_digest = enc_meta.map(|(d, _)| d);
        let enc_gen = enc_meta.map(|(_, g)| g);

        if authority.cancel_at == Some(RetrievalCancelPoint::BeforeFetch) {
            transitions.push("cancelled_before_fetch".to_owned());
            return build_receipt(
                request,
                authority,
                IncidentRetrievalState::Cancelled,
                transitions,
                Some(ERR_CANCELLED),
                "cooperative cancellation at BeforeFetch boundary; zero backend reads performed",
                enc_digest,
                enc_gen,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                false,
                None,
                cost,
                RetrievalRecoveryClass::SafeRetry,
                true,
                "rerun retrieval without cancellation",
            );
        }

        transitions.push("fetching_root_manifest".to_owned());
        let mut verified_records: BTreeMap<ContentDigest, VerifiedObjectRecord> = BTreeMap::new();
        let mut missing_objects: Vec<ContentDigest> = Vec::new();
        let mut corrupt_objects: Vec<ContentDigest> = Vec::new();
        let mut lagging_objects: Vec<ContentDigest> = Vec::new();
        let mut witnesses: Vec<RetrievabilityWitness> = Vec::new();
        let mut manifests_post_order: Vec<ObjectManifest> = Vec::new();

        // Helper closure to finalize early failures without publishing any manifest root.
        let fail_early = |state: IncidentRetrievalState,
                          code: &'static str,
                          recovery: RetrievalRecoveryClass,
                          safe_retry: bool,
                          detail: String,
                          remediation: &'static str,
                          trans: &mut Vec<String>,
                          verified: &BTreeMap<ContentDigest, VerifiedObjectRecord>,
                          missing: &[ContentDigest],
                          corrupt: &[ContentDigest],
                          lagging: &[ContentDigest],
                          wits: &[RetrievabilityWitness],
                          c: RetrievalCostRow| {
            trans.push(state.as_str().to_owned());
            build_receipt(
                request,
                authority,
                state,
                trans.clone(),
                Some(code),
                detail,
                enc_digest,
                enc_gen,
                verified.values().cloned().collect(),
                missing.to_vec(),
                corrupt.to_vec(),
                lagging.to_vec(),
                wits.to_vec(),
                false,
                None,
                c,
                recovery,
                safe_retry,
                remediation,
            )
        };

        // Fetch, verify, and decode the root manifest.
        let root_obj = match fetch_with_bounded_retries(
            backend,
            request.root_digest,
            request.budget,
            &mut cost,
        ) {
            Ok(obj) => obj,
            Err((code, state, recovery, safe_retry, detail, remediation)) => {
                match state {
                    IncidentRetrievalState::QuarantinedCorrupt => {
                        corrupt_objects.push(request.root_digest)
                    }
                    IncidentRetrievalState::Indeterminate => {
                        lagging_objects.push(request.root_digest)
                    }
                    _ => missing_objects.push(request.root_digest),
                }
                return fail_early(
                    state,
                    code,
                    recovery,
                    safe_retry,
                    detail,
                    remediation,
                    &mut transitions,
                    &verified_records,
                    &missing_objects,
                    &corrupt_objects,
                    &lagging_objects,
                    &witnesses,
                    cost,
                );
            }
        };

        if root_obj.bytes.len() as u64 > request.budget.max_total_bytes {
            return fail_early(
                IncidentRetrievalState::PartialPreserved,
                ERR_BUDGET,
                RetrievalRecoveryClass::RetryWithHigherBudget,
                true,
                format!(
                    "root manifest size {} exceeds max_total_bytes {}",
                    root_obj.bytes.len(),
                    request.budget.max_total_bytes
                ),
                "retry with a higher max_total_bytes budget",
                &mut transitions,
                &verified_records,
                &missing_objects,
                &corrupt_objects,
                &lagging_objects,
                &witnesses,
                cost,
            );
        }

        if root_obj.state.rank() < request.min_publication_state.rank()
            || root_obj.state == PublicationState::Retired
        {
            return fail_early(
                IncidentRetrievalState::PartialPreserved,
                ERR_DURABILITY,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                format!(
                    "root manifest state {} is below required floor {}",
                    root_obj.state.as_str(),
                    request.min_publication_state.as_str()
                ),
                "wait for archive replication/durability completion before incident retrieval",
                &mut transitions,
                &verified_records,
                &missing_objects,
                &corrupt_objects,
                &lagging_objects,
                &witnesses,
                cost,
            );
        }

        let root_actual = ContentDigest::sha256(&root_obj.bytes);
        if root_actual != request.root_digest {
            corrupt_objects.push(request.root_digest);
            return fail_early(
                IncidentRetrievalState::QuarantinedCorrupt,
                ERR_CORRUPT,
                RetrievalRecoveryClass::QuarantineAndRepair,
                false,
                format!(
                    "root manifest bytes re-hash mismatch: expected {}, observed {}",
                    request.root_digest, root_actual
                ),
                "quarantine corrupt archive root and repair from intact replica",
                &mut transitions,
                &verified_records,
                &missing_objects,
                &corrupt_objects,
                &lagging_objects,
                &witnesses,
                cost,
            );
        }

        let root_manifest = match ObjectManifest::from_canonical_bytes(&root_obj.bytes) {
            Ok(m) if m.root() == request.root_digest => m,
            Ok(_) | Err(_) => {
                corrupt_objects.push(request.root_digest);
                return fail_early(
                    IncidentRetrievalState::QuarantinedCorrupt,
                    ERR_CORRUPT,
                    RetrievalRecoveryClass::QuarantineAndRepair,
                    false,
                    "root object bytes are not a valid canonical ObjectManifest".to_owned(),
                    "verify incident root digest points to a canonical fss.object_manifest.v1 object",
                    &mut transitions,
                    &verified_records,
                    &missing_objects,
                    &corrupt_objects,
                    &lagging_objects,
                    &witnesses,
                    cost,
                );
            }
        };

        if let Some(expected_kind) = &request.expected_manifest_kind
            && root_manifest.kind() != expected_kind
        {
            return fail_early(
                IncidentRetrievalState::Refused,
                ERR_INPUT,
                RetrievalRecoveryClass::OperatorActionRequired,
                false,
                format!(
                    "root manifest kind '{}' does not match expected '{}'",
                    root_manifest.kind(),
                    expected_kind
                ),
                "confirm incident root digest and expected_manifest_kind",
                &mut transitions,
                &verified_records,
                &missing_objects,
                &corrupt_objects,
                &lagging_objects,
                &witnesses,
                cost,
            );
        }

        cost.bytes_verified = cost
            .bytes_verified
            .saturating_add(root_obj.bytes.len() as u64);
        cost.objects_verified = cost.objects_verified.saturating_add(1);
        verified_records.insert(
            request.root_digest,
            VerifiedObjectRecord {
                digest: request.root_digest,
                byte_len: root_obj.bytes.len() as u64,
                is_manifest: true,
                observed_state: root_obj.state,
                readable_copies: root_obj.readable_copies,
            },
        );

        if authority.cancel_at == Some(RetrievalCancelPoint::AfterRootManifestFetch) {
            transitions.push("cancelled_after_root_fetch".to_owned());
            return fail_early(
                IncidentRetrievalState::Cancelled,
                ERR_CANCELLED,
                RetrievalRecoveryClass::SafeRetry,
                true,
                "cooperative cancellation after root manifest decode; zero children staged and zero root published".to_owned(),
                "rerun retrieval without cancellation",
                &mut transitions,
                &verified_records,
                &missing_objects,
                &corrupt_objects,
                &lagging_objects,
                &witnesses,
                cost,
            );
        }

        // Iterative DFS traversal over children + declared nested manifests to build post-order
        // publication sequence while enforcing depth, cycle, object, byte, and op bounds.
        transitions.push("fetching_closure_children".to_owned());
        let mut active_ancestors: BTreeSet<ContentDigest> = BTreeSet::from([request.root_digest]);
        let mut expanded_manifests: BTreeSet<ContentDigest> = BTreeSet::new();
        let mut published_order_seen: BTreeSet<ContentDigest> = BTreeSet::new();
        let mut leaf_digests: BTreeSet<ContentDigest> = BTreeSet::new();
        let mut children_verified_counter: usize = 0;

        enum WalkFrame {
            VisitChild { digest: ContentDigest, depth: usize },
            FinishManifest(ObjectManifest),
        }

        let mut stack: Vec<WalkFrame> = Vec::new();
        stack.push(WalkFrame::FinishManifest(root_manifest.clone()));
        for &child in root_manifest.children().iter().rev() {
            stack.push(WalkFrame::VisitChild {
                digest: child,
                depth: 1,
            });
        }

        while let Some(frame) = stack.pop() {
            match frame {
                WalkFrame::FinishManifest(manifest) => {
                    let mroot = manifest.root();
                    active_ancestors.remove(&mroot);
                    if published_order_seen.insert(mroot) {
                        manifests_post_order.push(manifest);
                    }
                }
                WalkFrame::VisitChild { digest, depth } => {
                    if active_ancestors.contains(&digest) {
                        corrupt_objects.push(digest);
                        return fail_early(
                            IncidentRetrievalState::QuarantinedCorrupt,
                            ERR_CYCLE_OR_DEPTH,
                            RetrievalRecoveryClass::QuarantineAndRepair,
                            false,
                            format!("manifest cycle detected reaching ancestor {digest}"),
                            "quarantine cyclic manifest graph",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }
                    if depth > request.budget.max_depth {
                        return fail_early(
                            IncidentRetrievalState::QuarantinedCorrupt,
                            ERR_CYCLE_OR_DEPTH,
                            RetrievalRecoveryClass::RetryWithHigherBudget,
                            false,
                            format!(
                                "manifest depth {depth} exceeds budget max_depth {}",
                                request.budget.max_depth
                            ),
                            "inspect nested manifest depth or increase max_depth within MAX_RETRIEVAL_DEPTH",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }
                    if verified_records.contains_key(&digest) {
                        cost.objects_reused_dedup = cost.objects_reused_dedup.saturating_add(1);
                        continue;
                    }
                    if verified_records.len() >= request.budget.max_objects {
                        return fail_early(
                            IncidentRetrievalState::PartialPreserved,
                            ERR_BUDGET,
                            RetrievalRecoveryClass::RetryWithHigherBudget,
                            true,
                            format!(
                                "object count budget exhausted ({}) before fetching {digest}",
                                request.budget.max_objects
                            ),
                            "retry retrieval with a larger max_objects budget",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }

                    let obj = match fetch_with_bounded_retries(
                        backend,
                        digest,
                        request.budget,
                        &mut cost,
                    ) {
                        Ok(o) => o,
                        Err((code, state, recovery, safe_retry, detail, remediation)) => {
                            match state {
                                IncidentRetrievalState::QuarantinedCorrupt => {
                                    corrupt_objects.push(digest)
                                }
                                IncidentRetrievalState::Indeterminate => {
                                    lagging_objects.push(digest)
                                }
                                _ => missing_objects.push(digest),
                            }
                            return fail_early(
                                state,
                                code,
                                recovery,
                                safe_retry,
                                detail,
                                remediation,
                                &mut transitions,
                                &verified_records,
                                &missing_objects,
                                &corrupt_objects,
                                &lagging_objects,
                                &witnesses,
                                cost,
                            );
                        }
                    };

                    let next_verified_bytes =
                        cost.bytes_verified.saturating_add(obj.bytes.len() as u64);
                    if next_verified_bytes > request.budget.max_total_bytes {
                        return fail_early(
                            IncidentRetrievalState::PartialPreserved,
                            ERR_BUDGET,
                            RetrievalRecoveryClass::RetryWithHigherBudget,
                            true,
                            format!(
                                "byte budget exceeded ({} > {}) at child {digest}",
                                next_verified_bytes, request.budget.max_total_bytes
                            ),
                            "retry retrieval with a larger max_total_bytes budget",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }

                    if obj.state.rank() < request.min_publication_state.rank()
                        || obj.state == PublicationState::Retired
                    {
                        return fail_early(
                            IncidentRetrievalState::PartialPreserved,
                            ERR_DURABILITY,
                            RetrievalRecoveryClass::OperatorActionRequired,
                            false,
                            format!(
                                "child {digest} state {} is below required floor {}",
                                obj.state.as_str(),
                                request.min_publication_state.as_str()
                            ),
                            "wait for child durability/replication before incident retrieval",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }

                    let actual = ContentDigest::sha256(&obj.bytes);
                    if actual != digest {
                        corrupt_objects.push(digest);
                        return fail_early(
                            IncidentRetrievalState::QuarantinedCorrupt,
                            ERR_CORRUPT,
                            RetrievalRecoveryClass::QuarantineAndRepair,
                            false,
                            format!(
                                "child byte re-hash mismatch: expected {digest}, observed {actual}"
                            ),
                            "quarantine corrupt child object and restore from healthy replica or repair symbols",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }

                    let is_declared_nested = request.declared_nested_manifests.contains(&digest);
                    if is_declared_nested {
                        let sub = match ObjectManifest::from_canonical_bytes(&obj.bytes) {
                            Ok(m) if m.root() == digest => m,
                            Ok(_) | Err(_) => {
                                corrupt_objects.push(digest);
                                return fail_early(
                                    IncidentRetrievalState::QuarantinedCorrupt,
                                    ERR_CORRUPT,
                                    RetrievalRecoveryClass::QuarantineAndRepair,
                                    false,
                                    format!("declared nested manifest {digest} is malformed"),
                                    "repair or verify declared nested manifest bytes",
                                    &mut transitions,
                                    &verified_records,
                                    &missing_objects,
                                    &corrupt_objects,
                                    &lagging_objects,
                                    &witnesses,
                                    cost,
                                );
                            }
                        };
                        if expanded_manifests.insert(digest) {
                            active_ancestors.insert(digest);
                            stack.push(WalkFrame::FinishManifest(sub.clone()));
                            for &grandchild in sub.children().iter().rev() {
                                stack.push(WalkFrame::VisitChild {
                                    digest: grandchild,
                                    depth: depth + 1,
                                });
                            }
                        }
                    } else {
                        // Stage and verify opaque leaf/metadata payload immediately so valid partial
                        // evidence survives later faults while keeping the root unpublished.
                        let stage_res = target_store.stage(&obj.bytes).and_then(|d| {
                            if d != digest {
                                Err(ObjectError::Corrupt(digest))
                            } else {
                                target_store.verify(d)
                            }
                        });
                        if let Err(err) = stage_res {
                            return fail_early(
                                IncidentRetrievalState::PartialPreserved,
                                ERR_CUSTODY,
                                RetrievalRecoveryClass::OperatorActionRequired,
                                false,
                                format!("target custody refused staging child {digest}: {err}"),
                                "inspect target verification store limits and tombstones",
                                &mut transitions,
                                &verified_records,
                                &missing_objects,
                                &corrupt_objects,
                                &lagging_objects,
                                &witnesses,
                                cost,
                            );
                        }
                        leaf_digests.insert(digest);
                    }

                    cost.bytes_verified = next_verified_bytes;
                    cost.objects_verified = cost.objects_verified.saturating_add(1);
                    verified_records.insert(
                        digest,
                        VerifiedObjectRecord {
                            digest,
                            byte_len: obj.bytes.len() as u64,
                            is_manifest: is_declared_nested,
                            observed_state: obj.state,
                            readable_copies: obj.readable_copies,
                        },
                    );

                    if authority.cancel_at
                        == Some(RetrievalCancelPoint::AfterChildFetch(
                            children_verified_counter,
                        ))
                    {
                        transitions.push("cancelled_mid_closure".to_owned());
                        return fail_early(
                            IncidentRetrievalState::Cancelled,
                            ERR_CANCELLED,
                            RetrievalRecoveryClass::SafeRetry,
                            true,
                            format!(
                                "cooperative cancellation after child ordinal {children_verified_counter}; verified partial children preserved, zero root published"
                            ),
                            "rerun retrieval without cancellation",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }
                    children_verified_counter += 1;
                }
            }
        }

        transitions.push("staged_all_closure_objects".to_owned());

        // Optional encryption-context coverage check: every retrieved leaf object must be covered.
        if let Some(binding) = &request.encryption_binding {
            transitions.push("verifying_encryption_context".to_owned());
            let protected: BTreeSet<ContentDigest> =
                binding.manifest.protected_objects.iter().copied().collect();
            for leaf in &leaf_digests {
                if !protected.contains(leaf) {
                    return fail_early(
                        IncidentRetrievalState::PartialPreserved,
                        ERR_ENCRYPTION,
                        RetrievalRecoveryClass::OperatorActionRequired,
                        false,
                        format!(
                            "leaf object {leaf} is absent from pinned encryption-context manifest {}",
                            binding.expected_manifest_digest
                        ),
                        "verify encryption-context coverage before activating incident closure",
                        &mut transitions,
                        &verified_records,
                        &missing_objects,
                        &corrupt_objects,
                        &lagging_objects,
                        &witnesses,
                        cost,
                    );
                }
            }
        }

        // Optional witnessed retrievability probes across the full closure.
        if request.require_retrievability_witness {
            if authority.cancel_at == Some(RetrievalCancelPoint::BeforeWitnessVerification) {
                transitions.push("cancelled_before_witnesses".to_owned());
                return fail_early(
                    IncidentRetrievalState::Cancelled,
                    ERR_CANCELLED,
                    RetrievalRecoveryClass::SafeRetry,
                    true,
                    "cooperative cancellation at BeforeWitnessVerification; zero root published"
                        .to_owned(),
                    "rerun retrieval without cancellation",
                    &mut transitions,
                    &verified_records,
                    &missing_objects,
                    &corrupt_objects,
                    &lagging_objects,
                    &witnesses,
                    cost,
                );
            }
            transitions.push("verifying_retrievability_witnesses".to_owned());
            for &digest in verified_records.keys() {
                if cost.backend_ops >= request.budget.max_backend_ops {
                    return fail_early(
                        IncidentRetrievalState::PartialPreserved,
                        ERR_BUDGET,
                        RetrievalRecoveryClass::RetryWithHigherBudget,
                        true,
                        format!(
                            "backend operation budget exhausted ({}) probing witness for {digest}",
                            request.budget.max_backend_ops
                        ),
                        "retry with higher max_backend_ops budget",
                        &mut transitions,
                        &verified_records,
                        &missing_objects,
                        &corrupt_objects,
                        &lagging_objects,
                        &witnesses,
                        cost,
                    );
                }
                cost.backend_ops = cost.backend_ops.saturating_add(1);
                match backend.probe_retrievability(digest, authority.now) {
                    Ok(w) => {
                        if w.digest != digest
                            || w.state.rank() < request.min_publication_state.rank()
                            || w.state == PublicationState::Retired
                            || w.readable_copies == 0
                        {
                            return fail_early(
                                IncidentRetrievalState::Indeterminate,
                                ERR_WITNESS,
                                RetrievalRecoveryClass::QuarantineAndRepair,
                                false,
                                format!(
                                    "retrievability witness for {digest} did not satisfy durability floor {}",
                                    request.min_publication_state.as_str()
                                ),
                                "verify replica count and publication state before trusting archive",
                                &mut transitions,
                                &verified_records,
                                &missing_objects,
                                &corrupt_objects,
                                &lagging_objects,
                                &witnesses,
                                cost,
                            );
                        }
                        cost.witnesses_verified = cost.witnesses_verified.saturating_add(1);
                        witnesses.push(w);
                    }
                    Err(err) => {
                        return fail_early(
                            IncidentRetrievalState::Indeterminate,
                            ERR_WITNESS,
                            RetrievalRecoveryClass::QuarantineAndRepair,
                            false,
                            format!("retrievability probe failed for {digest}: {err}"),
                            "schedule archive scrub/repair and re-verify retrievability",
                            &mut transitions,
                            &verified_records,
                            &missing_objects,
                            &corrupt_objects,
                            &lagging_objects,
                            &witnesses,
                            cost,
                        );
                    }
                }
            }
        }

        if authority.cancel_at == Some(RetrievalCancelPoint::BeforeRootPublish) {
            transitions.push("cancelled_before_root_publish".to_owned());
            return fail_early(
                IncidentRetrievalState::Cancelled,
                ERR_CANCELLED,
                RetrievalRecoveryClass::SafeRetry,
                true,
                "cooperative cancellation at BeforeRootPublish; verified children retained, zero root published".to_owned(),
                "rerun retrieval without cancellation to publish verified closure root",
                &mut transitions,
                &verified_records,
                &missing_objects,
                &corrupt_objects,
                &lagging_objects,
                &witnesses,
                cost,
            );
        }

        // Strict post-order child-first / root-last manifest publication into target custody.
        transitions.push("publishing_manifests_root_last".to_owned());
        for manifest in manifests_post_order {
            let mroot = manifest.root();
            if let Err(err) = target_store.publish_manifest(manifest) {
                return fail_early(
                    IncidentRetrievalState::PartialPreserved,
                    ERR_CUSTODY,
                    RetrievalRecoveryClass::OperatorActionRequired,
                    false,
                    format!("target custody refused root-last publication of {mroot}: {err}"),
                    "inspect target verification store limits and child custody",
                    &mut transitions,
                    &verified_records,
                    &missing_objects,
                    &corrupt_objects,
                    &lagging_objects,
                    &witnesses,
                    cost,
                );
            }
        }

        // Final independent closure verification inside target custody before sealing receipt.
        let expected_count = verified_records.len();
        match target_store.verify_closure(request.root_digest) {
            Ok(closure_count) if closure_count == expected_count => {}
            Ok(closure_count) => {
                return fail_early(
                    IncidentRetrievalState::QuarantinedCorrupt,
                    ERR_CORRUPT,
                    RetrievalRecoveryClass::QuarantineAndRepair,
                    false,
                    format!(
                        "target closure object count mismatch: expected {expected_count}, verified {closure_count}"
                    ),
                    "quarantine target verification store and repeat incident retrieval",
                    &mut transitions,
                    &verified_records,
                    &missing_objects,
                    &corrupt_objects,
                    &lagging_objects,
                    &witnesses,
                    cost,
                );
            }
            Err(err) => {
                return fail_early(
                    IncidentRetrievalState::QuarantinedCorrupt,
                    ERR_CORRUPT,
                    RetrievalRecoveryClass::QuarantineAndRepair,
                    false,
                    format!("final target closure verification failed: {err}"),
                    "quarantine target verification store and repeat incident retrieval",
                    &mut transitions,
                    &verified_records,
                    &missing_objects,
                    &corrupt_objects,
                    &lagging_objects,
                    &witnesses,
                    cost,
                );
            }
        }

        let ordered_records: Vec<VerifiedObjectRecord> = verified_records.into_values().collect();
        let mut sorted_witnesses = witnesses;
        sorted_witnesses.sort_by_key(|w| w.digest);
        let closure_digest = compute_closure_digest(
            request.root_digest,
            &ordered_records,
            &sorted_witnesses,
            enc_digest,
        );

        transitions.push("verified".to_owned());
        build_receipt(
            request,
            authority,
            IncidentRetrievalState::Verified,
            transitions,
            None,
            format!(
                "incident closure verified and published root-last ({} unique objects, {} bytes)",
                ordered_records.len(),
                cost.bytes_verified
            ),
            enc_digest,
            enc_gen,
            ordered_records,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            sorted_witnesses,
            true,
            Some(closure_digest),
            cost,
            RetrievalRecoveryClass::None,
            false,
            "none",
        )
    }

    /// Independently verifies a persisted [`IncidentRetrievalReceipt`] against `target_store`.
    ///
    /// Detects receipt tampering, prohibited authority claims, secret leaks, post-retrieval
    /// target-custody corruption, closure digest drift, and root-before-complete leaks on
    /// non-`Verified` outcomes.
    pub fn verify_retrieval_receipt(
        receipt: &IncidentRetrievalReceipt,
        target_store: &InMemoryObjectStore,
    ) -> Result<(), RetrievalVerificationError> {
        if receipt.format_version != INCIDENT_RETRIEVAL_FORMAT_VERSION {
            return Err(RetrievalVerificationError {
                code: ERR_TAMPER,
                detail: format!("unexpected format_version {}", receipt.format_version),
            });
        }
        let expected_digest = receipt.compute_digest();
        if receipt.receipt_digest != expected_digest {
            return Err(RetrievalVerificationError {
                code: ERR_TAMPER,
                detail: format!(
                    "receipt_digest mismatch: recorded {}, computed {}",
                    receipt.receipt_digest, expected_digest
                ),
            });
        }
        if receipt.grants_effect_authority
            || receipt.can_mutate_canonical_ledger
            || receipt.certifies_physical_absence
        {
            return Err(RetrievalVerificationError {
                code: ERR_TAMPER,
                detail:
                    "receipt unlawfully asserts effect, ledger-mutation, or physical-absence authority"
                        .to_owned(),
            });
        }
        if contains_secret_or_credential_pattern(&receipt.incident_id)
            || contains_secret_or_credential_pattern(&receipt.request_id)
            || contains_secret_or_credential_pattern(&receipt.principal)
            || contains_secret_or_credential_pattern(&receipt.detail)
            || contains_secret_or_credential_pattern(&receipt.remediation)
        {
            return Err(RetrievalVerificationError {
                code: ERR_SECRET,
                detail: "receipt contains forbidden secret or credential pattern".to_owned(),
            });
        }

        if receipt.state == IncidentRetrievalState::Verified {
            if !receipt.root_published {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: "Verified receipt must have root_published=true".to_owned(),
                });
            }
            let Some(recorded_closure) = receipt.closure_digest else {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: "Verified receipt missing closure_digest".to_owned(),
                });
            };
            if !receipt.missing_objects.is_empty()
                || !receipt.corrupt_objects.is_empty()
                || !receipt.lagging_objects.is_empty()
            {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: "Verified receipt cannot list missing, corrupt, or lagging objects"
                        .to_owned(),
                });
            }
            let manifest = target_store
                .published_manifest(receipt.root_digest)
                .map_err(|e| RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: format!("root manifest not cleanly published in target store: {e}"),
                })?;
            if manifest.root() != receipt.root_digest {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: "published root digest differs from receipt root_digest".to_owned(),
                });
            }
            let closure_count = target_store
                .verify_closure(receipt.root_digest)
                .map_err(|e| RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: format!("target store closure verification failed: {e}"),
                })?;
            if closure_count != receipt.verified_objects.len() {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "target store closure count {} differs from receipt count {}",
                        closure_count,
                        receipt.verified_objects.len()
                    ),
                });
            }
            let mut expected_closure = BTreeSet::new();
            let mut queue = std::collections::VecDeque::new();
            queue.push_back(receipt.root_digest);
            while let Some(d) = queue.pop_front() {
                if !expected_closure.insert(d) {
                    continue;
                }
                if expected_closure.len() > MAX_RETRIEVAL_OBJECTS {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: "target store closure exceeds MAX_RETRIEVAL_OBJECTS".to_owned(),
                    });
                }
                if let Ok(m) = target_store.published_manifest(d) {
                    for &child in m.children() {
                        if !expected_closure.contains(&child) {
                            queue.push_back(child);
                        }
                    }
                }
            }
            let mut seen_verified = BTreeSet::new();
            for rec in &receipt.verified_objects {
                if !seen_verified.insert(rec.digest) {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!(
                            "duplicate verified object {} in receipt hides missing closure member",
                            rec.digest
                        ),
                    });
                }
                if rec.digest == receipt.root_digest && !rec.is_manifest {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: "root_digest verified record must have is_manifest=true".to_owned(),
                    });
                }
                let is_published_manifest = target_store.published_manifest(rec.digest).is_ok();
                if rec.is_manifest != is_published_manifest {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!(
                            "verified record {} is_manifest={} disagrees with published manifest state {}",
                            rec.digest, rec.is_manifest, is_published_manifest
                        ),
                    });
                }
                let bytes = target_store.read_verified(rec.digest).map_err(|e| {
                    RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!(
                            "object {} unreadable/corrupt in target store: {e}",
                            rec.digest
                        ),
                    }
                })?;
                if bytes.len() as u64 != rec.byte_len || ContentDigest::sha256(bytes) != rec.digest
                {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!(
                            "object {} length or SHA-256 mismatch during standalone verification",
                            rec.digest
                        ),
                    });
                }
            }
            if seen_verified != expected_closure {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail:
                        "verified_objects set differs from exact published closure of root_digest"
                            .to_owned(),
                });
            }
            let mut seen_witnesses = BTreeSet::new();
            for w in &receipt.witnesses {
                if !seen_witnesses.insert(w.digest) {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!("duplicate retrievability witness for {}", w.digest),
                    });
                }
                if !seen_verified.contains(&w.digest) {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!(
                            "retrievability witness references object {} outside verified closure",
                            w.digest
                        ),
                    });
                }
                if w.readable_copies == 0
                    || w.state == PublicationState::Retired
                    || w.state.rank() < PublicationState::Visible.rank()
                {
                    return Err(RetrievalVerificationError {
                        code: ERR_TAMPER,
                        detail: format!(
                            "retrievability witness for {} reports non-retrievable state {} or zero copies in Verified state",
                            w.digest,
                            w.state.as_str()
                        ),
                    });
                }
            }
            let recomputed_closure = compute_closure_digest(
                receipt.root_digest,
                &receipt.verified_objects,
                &receipt.witnesses,
                receipt.encryption_manifest_digest,
            );
            if recomputed_closure != recorded_closure {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "closure_digest mismatch: recorded {recorded_closure}, recomputed {recomputed_closure}"
                    ),
                });
            }
        } else {
            if receipt.root_published || receipt.closure_digest.is_some() {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "non-Verified state {} cannot claim root_published or closure_digest",
                        receipt.state.as_str()
                    ),
                });
            }
            if target_store.published_manifest(receipt.root_digest).is_ok() {
                return Err(RetrievalVerificationError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "root-last violation: target store published root despite non-Verified state {}",
                        receipt.state.as_str()
                    ),
                });
            }
        }

        Ok(())
    }
}
