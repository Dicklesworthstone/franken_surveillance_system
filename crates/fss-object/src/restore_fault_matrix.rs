#![forbid(unsafe_code)]
//! Deterministic remote archive restore and fault-injection matrix (`FSS-069`, `fss-x4a.13.9`).
//!
//! Runs a reproducible, bounded matrix of remote archive restore scenarios across real
//! [`ObjectManifest`] closures, [`EncryptionContextManifest`] bindings, [`CustodyLevel`] floors,
//! replica failover, duplicate/reordered deliveries, remote corruption, missing chunks, tombstones,
//! indeterminate remote observations, unauthorized roots, and cancellation at restore boundaries —
//! without reading local raw source media (`INV-046`, `INV-047`, `INV-048`, `INV-066`, `INV-067`,
//! `INV-075`).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, Generation, TimestampNs,
};

use crate::ObjectManifest;
use crate::closure::CustodyLevel;
use crate::encryption::{CipherSuite, EncryptionContextManifest};
use crate::incident_retrieval::{
    IncidentRetrievalAuthority, IncidentRetrievalError, IncidentRetrievalStatus,
    RetrievedObjectRecord, verify_incident_retrieval,
};

/// Registered digest domain for canonical remote archive restore/fault matrix receipts
/// (`SCHEMA-DOMAIN-OBJECT-RESTORE-FAULT-MATRIX-001`).
pub const RESTORE_FAULT_MATRIX_RECEIPT_DOMAIN: &str = "fss.object.restore_fault_matrix_receipt.v1";

/// Canonical binary format version for [`RestoreFaultMatrixReceipt`].
pub const RESTORE_FAULT_MATRIX_FORMAT_VERSION: u32 = 1;

/// Maximum scenarios admitted in one bounded restore/fault matrix execution.
pub const MAX_MATRIX_SCENARIOS: usize = 64;

/// Maximum UTF-8 bytes in scenario or matrix identifiers.
pub const MAX_MATRIX_LABEL_BYTES: usize = 128;

/// Closed taxonomy of remote archive restore fault scenarios required by `FSS-069`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RestoreFaultKind {
    /// Clean multi-level incident archive restore with full encryption coverage and `Retrievable` floor.
    NominalCleanRestore,
    /// Primary replica serves a bit-flipped chunk; verified secondary replica recovers cleanly.
    CorruptChunkReplicaFailover,
    /// Chunk missing across all replicas; partial verified siblings retained without fabrication.
    MissingChunkUnrecoverable,
    /// Remote object stuck at `Staged`/`Replicated` below `Retrievable` custody floor.
    BelowCustodyFloorStagedOrReplicated,
    /// Remote head/read observation remains indeterminate; never upgraded to verified.
    IndeterminateRemoteObservation,
    /// Target object tombstoned under retention/deletion policy.
    TombstonedDeletedObject,
    /// Unauthorized principal/root refused BEFORE reading object bytes or expanding graph.
    UnauthorizedIncidentRoot,
    /// Encryption context omits a retrieved leaf chunk.
    UncoveredEncryptionLeaf,
    /// Duplicate and out-of-order chunk arrival yields bit-identical verified root & bytes.
    DuplicateReorderedDeliveryIdempotent,
    /// Cooperative cancellation at restore boundary leaves zero staged/published partial state.
    CancelledAtRestoreBoundary,
}

impl RestoreFaultKind {
    /// Stable canonical machine label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NominalCleanRestore => "nominal_clean_restore",
            Self::CorruptChunkReplicaFailover => "corrupt_chunk_replica_failover",
            Self::MissingChunkUnrecoverable => "missing_chunk_unrecoverable",
            Self::BelowCustodyFloorStagedOrReplicated => "below_custody_floor_staged_or_replicated",
            Self::IndeterminateRemoteObservation => "indeterminate_remote_observation",
            Self::TombstonedDeletedObject => "tombstoned_deleted_object",
            Self::UnauthorizedIncidentRoot => "unauthorized_incident_root",
            Self::UncoveredEncryptionLeaf => "uncovered_encryption_leaf",
            Self::DuplicateReorderedDeliveryIdempotent => "duplicate_reordered_delivery_idempotent",
            Self::CancelledAtRestoreBoundary => "cancelled_at_restore_boundary",
        }
    }
}

impl CanonicalEncode for RestoreFaultKind {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(match self {
            Self::NominalCleanRestore => 1,
            Self::CorruptChunkReplicaFailover => 2,
            Self::MissingChunkUnrecoverable => 3,
            Self::BelowCustodyFloorStagedOrReplicated => 4,
            Self::IndeterminateRemoteObservation => 5,
            Self::TombstonedDeletedObject => 6,
            Self::UnauthorizedIncidentRoot => 7,
            Self::UncoveredEncryptionLeaf => 8,
            Self::DuplicateReorderedDeliveryIdempotent => 9,
            Self::CancelledAtRestoreBoundary => 10,
        });
    }
}

impl CanonicalDecode for RestoreFaultKind {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::NominalCleanRestore),
            2 => Ok(Self::CorruptChunkReplicaFailover),
            3 => Ok(Self::MissingChunkUnrecoverable),
            4 => Ok(Self::BelowCustodyFloorStagedOrReplicated),
            5 => Ok(Self::IndeterminateRemoteObservation),
            6 => Ok(Self::TombstonedDeletedObject),
            7 => Ok(Self::UnauthorizedIncidentRoot),
            8 => Ok(Self::UncoveredEncryptionLeaf),
            9 => Ok(Self::DuplicateReorderedDeliveryIdempotent),
            10 => Ok(Self::CancelledAtRestoreBoundary),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Non-collapsed restore outcome observed for one matrix case.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum RestoreScenarioOutcome {
    /// Complete archive closure restored and independently verified without local source.
    RestoredVerifiedComplete,
    /// Primary fault detected and recovered cleanly via verified replica failover.
    RecoveredViaReplicaFailover,
    /// Unrecoverable missing/corrupt/tombstoned/below-floor/uncovered defect preserved honestly.
    PartialDegradedPreserved,
    /// Remote observation remained indeterminate; never upgraded.
    IndeterminatePreserved,
    /// Unauthorized scope refused prior to byte read.
    UnauthorizedRefused,
    /// Cooperative cancellation drained cleanly with zero partial publication.
    CancelledCleanly,
}

impl RestoreScenarioOutcome {
    /// Stable canonical machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RestoredVerifiedComplete => "restored_verified_complete",
            Self::RecoveredViaReplicaFailover => "recovered_via_replica_failover",
            Self::PartialDegradedPreserved => "partial_degraded_preserved",
            Self::IndeterminatePreserved => "indeterminate_preserved",
            Self::UnauthorizedRefused => "unauthorized_refused",
            Self::CancelledCleanly => "cancelled_cleanly",
        }
    }
}

impl CanonicalEncode for RestoreScenarioOutcome {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u8(match self {
            Self::RestoredVerifiedComplete => 1,
            Self::RecoveredViaReplicaFailover => 2,
            Self::PartialDegradedPreserved => 3,
            Self::IndeterminatePreserved => 4,
            Self::UnauthorizedRefused => 5,
            Self::CancelledCleanly => 6,
        });
    }
}

impl CanonicalDecode for RestoreScenarioOutcome {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        match decoder.u8()? {
            1 => Ok(Self::RestoredVerifiedComplete),
            2 => Ok(Self::RecoveredViaReplicaFailover),
            3 => Ok(Self::PartialDegradedPreserved),
            4 => Ok(Self::IndeterminatePreserved),
            5 => Ok(Self::UnauthorizedRefused),
            6 => Ok(Self::CancelledCleanly),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// One executed row in the sealed restore/fault matrix receipt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreFaultCaseReport {
    /// Exact scenario class exercised.
    pub kind: RestoreFaultKind,
    /// Expected non-collapsed outcome for this scenario.
    pub expected: RestoreScenarioOutcome,
    /// Observed non-collapsed outcome.
    pub observed: RestoreScenarioOutcome,
    /// Number of verified objects recorded in the case.
    pub verified_objects: u32,
    /// Cumulative verified bytes recorded in the case.
    pub verified_bytes: u64,
    /// Digest of the underlying incident retrieval witness (or cancellation sentinel).
    pub witness_digest: ContentDigest,
    /// Whether `observed == expected` and cleanup invariants held.
    pub passed: bool,
}

impl CanonicalEncode for RestoreFaultCaseReport {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.kind.encode_canonical(encoder);
        self.expected.encode_canonical(encoder);
        self.observed.encode_canonical(encoder);
        encoder.u32(self.verified_objects);
        encoder.u64(self.verified_bytes);
        encoder.digest(self.witness_digest);
        encoder.u8(u8::from(self.passed));
    }
}

impl CanonicalDecode for RestoreFaultCaseReport {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let kind = RestoreFaultKind::decode_canonical(decoder)?;
        let expected = RestoreScenarioOutcome::decode_canonical(decoder)?;
        let observed = RestoreScenarioOutcome::decode_canonical(decoder)?;
        let verified_objects = decoder.u32()?;
        let verified_bytes = decoder.u64()?;
        let witness_digest = decoder.digest()?;
        let passed = match decoder.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ContractError::InvalidIdentifier),
        };
        let outcome_counts_valid = match observed {
            RestoreScenarioOutcome::RestoredVerifiedComplete
            | RestoreScenarioOutcome::RecoveredViaReplicaFailover => verified_objects > 0,
            RestoreScenarioOutcome::UnauthorizedRefused
            | RestoreScenarioOutcome::CancelledCleanly => {
                verified_objects == 0 && verified_bytes == 0
            }
            RestoreScenarioOutcome::PartialDegradedPreserved
            | RestoreScenarioOutcome::IndeterminatePreserved => true,
        };
        if passed != (expected == observed)
            || (verified_objects == 0 && verified_bytes != 0)
            || !outcome_counts_valid
        {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(Self {
            kind,
            expected,
            observed,
            verified_objects,
            verified_bytes,
            witness_digest,
            passed,
        })
    }
}

/// Typed refusal for restore/fault matrix execution.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RestoreMatrixError {
    /// Invalid label, generation, or empty scenario list.
    InvalidConfiguration(&'static str),
    /// Internal manifest or encryption-context construction failed.
    FixtureConstructionFailed,
    /// Cooperative cancellation observed before completing matrix execution.
    Cancelled,
}

impl fmt::Display for RestoreMatrixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfiguration(why) => write!(f, "invalid restore matrix config: {why}"),
            Self::FixtureConstructionFailed => write!(f, "failed to construct restore fixture"),
            Self::Cancelled => write!(f, "restore/fault matrix execution cancelled"),
        }
    }
}

impl std::error::Error for RestoreMatrixError {}

fn is_clean_label(val: &str) -> bool {
    !val.is_empty()
        && val.len() <= MAX_MATRIX_LABEL_BYTES
        && !val
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

/// Canonical, tamper-evident proof receipt covering an entire remote archive restore/fault matrix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RestoreFaultMatrixReceipt {
    /// Format version (`RESTORE_FAULT_MATRIX_FORMAT_VERSION`).
    pub format_version: u32,
    /// Stable matrix run identifier.
    pub matrix_id: String,
    /// Deterministic scenario seed.
    pub seed: u64,
    /// Pinned archive/policy generation (`!= 0`).
    pub generation: Generation,
    /// Timestamp when matrix run completed.
    pub executed_at_ns: TimestampNs,
    /// Ordered per-scenario reports (unique `RestoreFaultKind`).
    pub cases: Vec<RestoreFaultCaseReport>,
    /// Count of passed scenarios (`cases_passed <= cases.len()`).
    pub cases_passed: u32,
    /// Always `false`: remote restore matrix never reads local raw source custody.
    pub read_local_source: bool,
    /// Domain-separated SHA-256 digest over all fields above.
    pub receipt_digest: ContentDigest,
}

impl RestoreFaultMatrixReceipt {
    /// Recomputes the exact domain-separated SHA-256 digest over all canonical fields.
    #[must_use]
    pub fn computed_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text(RESTORE_FAULT_MATRIX_RECEIPT_DOMAIN);
        encoder.u32(self.format_version);
        encoder.text(&self.matrix_id);
        encoder.u64(self.seed);
        encoder.u64(self.generation.0);
        encoder.i128(self.executed_at_ns.0);
        encoder.u64(self.cases.len() as u64);
        for case in &self.cases {
            case.encode_canonical(&mut encoder);
        }
        encoder.u32(self.cases_passed);
        encoder.u8(u8::from(self.read_local_source));
        ContentDigest::sha256(&encoder.finish())
    }

    /// Returns `true` iff `receipt_digest` matches [`Self::computed_digest`].
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        self.receipt_digest == self.computed_digest()
    }

    /// Returns `true` iff every case in the matrix passed and digest verifies cleanly.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        !self.cases.is_empty()
            && self.cases_passed as usize == self.cases.len()
            && self.cases.iter().all(|c| c.passed)
            && !self.read_local_source
            && self.verify_digest()
    }
}

impl CanonicalEncode for RestoreFaultMatrixReceipt {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u32(self.format_version);
        encoder.text(&self.matrix_id);
        encoder.u64(self.seed);
        encoder.u64(self.generation.0);
        encoder.i128(self.executed_at_ns.0);
        encoder.u64(self.cases.len() as u64);
        for case in &self.cases {
            case.encode_canonical(encoder);
        }
        encoder.u32(self.cases_passed);
        encoder.u8(u8::from(self.read_local_source));
        encoder.digest(self.receipt_digest);
    }
}

impl CanonicalDecode for RestoreFaultMatrixReceipt {
    fn decode_canonical(decoder: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let format_version = decoder.u32()?;
        if format_version != RESTORE_FAULT_MATRIX_FORMAT_VERSION {
            return Err(ContractError::InvalidIdentifier);
        }
        let matrix_id = decoder.text()?.to_owned();
        let seed = decoder.u64()?;
        let generation = Generation(decoder.u64()?);
        let executed_at_ns = TimestampNs(decoder.i128()?);
        let count =
            usize::try_from(decoder.u64()?).map_err(|_| ContractError::InvalidIdentifier)?;
        if !is_clean_label(&matrix_id)
            || generation.0 == 0
            || !(1..=MAX_MATRIX_SCENARIOS).contains(&count)
            || count > decoder.remaining() / 49
        {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut cases = Vec::with_capacity(count);
        let mut seen_kinds = BTreeSet::new();
        let mut actual_passed: u32 = 0;
        for _ in 0..count {
            let report = RestoreFaultCaseReport::decode_canonical(decoder)?;
            if !seen_kinds.insert(report.kind) {
                return Err(ContractError::InvalidIdentifier);
            }
            if report.passed {
                actual_passed = actual_passed.saturating_add(1);
            }
            cases.push(report);
        }
        let cases_passed = decoder.u32()?;
        let read_local_source = match decoder.u8()? {
            0 => false,
            1 => true,
            _ => return Err(ContractError::InvalidIdentifier),
        };
        let receipt_digest = decoder.digest()?;
        if cases_passed != actual_passed || read_local_source {
            return Err(ContractError::InvalidIdentifier);
        }

        let receipt = Self {
            format_version,
            matrix_id,
            seed,
            generation,
            executed_at_ns,
            cases,
            cases_passed,
            read_local_source,
            receipt_digest,
        };
        if !receipt.verify_digest() {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(receipt)
    }
}

/// Returns all 10 standard scenarios covering the complete `FSS-069` remote archive restore/fault matrix.
#[must_use]
pub const fn standard_restore_fault_scenarios() -> [RestoreFaultKind; 10] {
    [
        RestoreFaultKind::NominalCleanRestore,
        RestoreFaultKind::CorruptChunkReplicaFailover,
        RestoreFaultKind::MissingChunkUnrecoverable,
        RestoreFaultKind::BelowCustodyFloorStagedOrReplicated,
        RestoreFaultKind::IndeterminateRemoteObservation,
        RestoreFaultKind::TombstonedDeletedObject,
        RestoreFaultKind::UnauthorizedIncidentRoot,
        RestoreFaultKind::UncoveredEncryptionLeaf,
        RestoreFaultKind::DuplicateReorderedDeliveryIdempotent,
        RestoreFaultKind::CancelledAtRestoreBoundary,
    ]
}

fn leaf(payload: Vec<u8>, custody: CustodyLevel) -> (ContentDigest, RetrievedObjectRecord) {
    let digest = ContentDigest::sha256(&payload);
    (
        digest,
        RetrievedObjectRecord {
            digest,
            bytes: payload,
            observed_custody: custody,
            is_manifest: false,
            tombstoned: false,
            indeterminate_remote_state: false,
        },
    )
}

fn manifest_rec(
    manifest: &ObjectManifest,
    custody: CustodyLevel,
) -> (ContentDigest, RetrievedObjectRecord) {
    let bytes = manifest.canonical_bytes();
    let digest = manifest.root();
    (
        digest,
        RetrievedObjectRecord {
            digest,
            bytes,
            observed_custody: custody,
            is_manifest: true,
            tombstoned: false,
            indeterminate_remote_state: false,
        },
    )
}

fn seeded_payload(seed: u64, tag: u8, len: usize) -> Vec<u8> {
    let mut state = seed ^ (u64::from(tag) << 56) ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        out.push((state >> 56) as u8);
    }
    out
}

/// Executes the deterministic remote archive restore & fault-injection matrix for `scenarios`,
/// exercising real [`ObjectManifest`] closures, [`EncryptionContextManifest`] coverage, replica
/// failover, custody-floor enforcement, and cooperative cancellation without reading local source.
pub fn run_restore_fault_matrix(
    matrix_id: &str,
    seed: u64,
    generation: Generation,
    executed_at_ns: TimestampNs,
    scenarios: &[RestoreFaultKind],
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<RestoreFaultMatrixReceipt, RestoreMatrixError> {
    if !is_clean_label(matrix_id)
        || generation.0 == 0
        || !(1..=MAX_MATRIX_SCENARIOS).contains(&scenarios.len())
    {
        return Err(RestoreMatrixError::InvalidConfiguration(
            "invalid_matrix_args",
        ));
    }
    let mut unique = BTreeSet::new();
    for &s in scenarios {
        if !unique.insert(s) {
            return Err(RestoreMatrixError::InvalidConfiguration(
                "duplicate_scenario",
            ));
        }
    }
    if is_cancelled() {
        return Err(RestoreMatrixError::Cancelled);
    }

    // Build deterministic 2-tier archive incident graph (root -> [seg_manifest, meta], seg -> [c0, c1]).
    let (c0_d, c0_r) = leaf(seeded_payload(seed, 1, 96), CustodyLevel::Retrievable);
    let (c1_d, c1_r) = leaf(seeded_payload(seed, 2, 112), CustodyLevel::Retrievable);
    let (meta_d, meta_r) = leaf(seeded_payload(seed, 3, 64), CustodyLevel::Retrievable);
    let seg = ObjectManifest::new("segment", [c0_d, c1_d], None)
        .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
    let (seg_d, seg_r) = manifest_rec(&seg, CustodyLevel::Retrievable);
    let root = ObjectManifest::new("incident", [seg_d], Some(meta_d))
        .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
    let (root_d, root_r) = manifest_rec(&root, CustodyLevel::Retrievable);

    let full_enc = EncryptionContextManifest::genesis(
        CipherSuite::ChaCha20Poly1305,
        "kms:archive:matrix-v1",
        [0x5A; 16],
        vec![c0_d, c1_d, meta_d],
    )
    .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;

    let mut clean_store = BTreeMap::new();
    clean_store.insert(c0_d, c0_r.clone());
    clean_store.insert(c1_d, c1_r.clone());
    clean_store.insert(meta_d, meta_r.clone());
    clean_store.insert(seg_d, seg_r.clone());
    clean_store.insert(root_d, root_r.clone());

    let base_auth = IncidentRetrievalAuthority {
        incident_id: format!("inc:{matrix_id}"),
        principal_id: "owner:restore-drill".to_owned(),
        authority_grant_digest: ContentDigest::sha256(b"grant:fss-069-restore-matrix"),
        generation,
        allowed_incident_roots: BTreeSet::from([root_d]),
        required_custody_floor: CustodyLevel::Retrievable,
        max_objects: 64,
        max_bytes: 1024 * 1024,
    };

    let mut cases = Vec::with_capacity(scenarios.len());
    let mut cases_passed: u32 = 0;

    for &kind in scenarios {
        if is_cancelled() {
            return Err(RestoreMatrixError::Cancelled);
        }
        let report = match kind {
            RestoreFaultKind::NominalCleanRestore => {
                let r = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &clean_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status == IncidentRetrievalStatus::VerifiedRetrievableComplete
                    && r.verified_objects.len() == 5
                {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                } else {
                    RestoreScenarioOutcome::PartialDegradedPreserved
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::RestoredVerifiedComplete,
                    observed,
                    r.verified_objects.len() as u32,
                    r.verified_bytes,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::CorruptChunkReplicaFailover => {
                // Primary replica serves bit-flipped c1; primary verification MUST reject c1,
                // then failover fetches verified c1 from secondary replica and completes!
                let mut primary = clean_store.clone();
                if let Some(bad) = primary.get_mut(&c1_d) {
                    bad.bytes[0] ^= 0xA5;
                }
                let r_primary = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &primary,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let mut observed = RestoreScenarioOutcome::PartialDegradedPreserved;
                let mut final_objects = r_primary.verified_objects.len() as u32;
                let mut final_bytes = r_primary.verified_bytes;
                let mut final_digest = r_primary.receipt_digest;
                if r_primary.status == IncidentRetrievalStatus::PartialCorruptOrMissing
                    && r_primary.corrupt_digests == vec![c1_d]
                {
                    // Fail over corrupt digest from verified secondary replica (`clean_store`).
                    let mut healed = primary;
                    if let Some(good_c1) = clean_store.get(&c1_d) {
                        healed.insert(c1_d, good_c1.clone());
                    }
                    let r_failover = verify_incident_retrieval(
                        &base_auth,
                        root_d,
                        &healed,
                        Some(&full_enc),
                        executed_at_ns,
                        || false,
                    )
                    .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                    if r_failover.status == IncidentRetrievalStatus::VerifiedRetrievableComplete
                        && r_failover.verified_objects.len() == 5
                    {
                        observed = RestoreScenarioOutcome::RecoveredViaReplicaFailover;
                        final_objects = r_failover.verified_objects.len() as u32;
                        final_bytes = r_failover.verified_bytes;
                        final_digest = r_failover.receipt_digest;
                    }
                }
                make_case(
                    kind,
                    RestoreScenarioOutcome::RecoveredViaReplicaFailover,
                    observed,
                    final_objects,
                    final_bytes,
                    final_digest,
                )
            }
            RestoreFaultKind::MissingChunkUnrecoverable => {
                let mut missing_store = clean_store.clone();
                missing_store.remove(&c0_d);
                let r = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &missing_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status == IncidentRetrievalStatus::PartialCorruptOrMissing
                    && r.missing_digests == vec![c0_d]
                    && r.verified_objects.len() == 4
                {
                    RestoreScenarioOutcome::PartialDegradedPreserved
                } else {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::PartialDegradedPreserved,
                    observed,
                    r.verified_objects.len() as u32,
                    r.verified_bytes,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::BelowCustodyFloorStagedOrReplicated => {
                let mut staged_store = clean_store.clone();
                if let Some(rec) = staged_store.get_mut(&c1_d) {
                    rec.observed_custody = CustodyLevel::Replicated;
                }
                let r = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &staged_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status == IncidentRetrievalStatus::PartialCorruptOrMissing
                    && r.below_custody_floor_digests == vec![c1_d]
                {
                    RestoreScenarioOutcome::PartialDegradedPreserved
                } else {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::PartialDegradedPreserved,
                    observed,
                    r.verified_objects.len() as u32,
                    r.verified_bytes,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::IndeterminateRemoteObservation => {
                let mut indet_store = clean_store.clone();
                if let Some(rec) = indet_store.get_mut(&meta_d) {
                    rec.indeterminate_remote_state = true;
                }
                let r = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &indet_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status
                    == IncidentRetrievalStatus::IndeterminateRemoteObservation
                    && r.indeterminate_digests == vec![meta_d]
                {
                    RestoreScenarioOutcome::IndeterminatePreserved
                } else {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::IndeterminatePreserved,
                    observed,
                    r.verified_objects.len() as u32,
                    r.verified_bytes,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::TombstonedDeletedObject => {
                let mut tomb_store = clean_store.clone();
                if let Some(rec) = tomb_store.get_mut(&c0_d) {
                    rec.tombstoned = true;
                }
                let r = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &tomb_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status == IncidentRetrievalStatus::PartialCorruptOrMissing
                    && r.tombstoned_digests == vec![c0_d]
                {
                    RestoreScenarioOutcome::PartialDegradedPreserved
                } else {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::PartialDegradedPreserved,
                    observed,
                    r.verified_objects.len() as u32,
                    r.verified_bytes,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::UnauthorizedIncidentRoot => {
                let mut unauth = base_auth.clone();
                unauth.allowed_incident_roots =
                    BTreeSet::from([ContentDigest::sha256(b"other-incident")]);
                let r = verify_incident_retrieval(
                    &unauth,
                    root_d,
                    &clean_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status == IncidentRetrievalStatus::UnauthorizedScope
                    && r.verified_objects.is_empty()
                    && r.verified_bytes == 0
                {
                    RestoreScenarioOutcome::UnauthorizedRefused
                } else {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::UnauthorizedRefused,
                    observed,
                    0,
                    0,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::UncoveredEncryptionLeaf => {
                let partial_enc = EncryptionContextManifest::genesis(
                    CipherSuite::ChaCha20Poly1305,
                    "kms:archive:matrix-v1",
                    [0x5A; 16],
                    vec![c0_d, meta_d], // omits c1_d
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let r = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &clean_store,
                    Some(&partial_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r.status == IncidentRetrievalStatus::PartialCorruptOrMissing
                    && r.uncovered_encryption_digests == vec![c1_d]
                {
                    RestoreScenarioOutcome::PartialDegradedPreserved
                } else {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::PartialDegradedPreserved,
                    observed,
                    r.verified_objects.len() as u32,
                    r.verified_bytes,
                    r.receipt_digest,
                )
            }
            RestoreFaultKind::DuplicateReorderedDeliveryIdempotent => {
                // Deliver objects in reversed order with duplicate insertions; receipt digest must
                // match canonical clean restore bit-for-bit!
                let mut reordered = BTreeMap::new();
                for (d, rec) in [
                    (meta_d, meta_r.clone()),
                    (c1_d, c1_r.clone()),
                    (c1_d, c1_r.clone()),
                    (root_d, root_r.clone()),
                    (c0_d, c0_r.clone()),
                    (seg_d, seg_r.clone()),
                ] {
                    reordered.insert(d, rec);
                }
                let r_clean = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &clean_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let r_reord = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &reordered,
                    Some(&full_enc),
                    executed_at_ns,
                    || false,
                )
                .map_err(|_| RestoreMatrixError::FixtureConstructionFailed)?;
                let observed = if r_reord == r_clean
                    && r_reord.status == IncidentRetrievalStatus::VerifiedRetrievableComplete
                {
                    RestoreScenarioOutcome::RestoredVerifiedComplete
                } else {
                    RestoreScenarioOutcome::PartialDegradedPreserved
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::RestoredVerifiedComplete,
                    observed,
                    r_reord.verified_objects.len() as u32,
                    r_reord.verified_bytes,
                    r_reord.receipt_digest,
                )
            }
            RestoreFaultKind::CancelledAtRestoreBoundary => {
                let mut steps = 0_u32;
                let res = verify_incident_retrieval(
                    &base_auth,
                    root_d,
                    &clean_store,
                    Some(&full_enc),
                    executed_at_ns,
                    || {
                        steps += 1;
                        steps >= 3 // cancel mid-traversal after root manifest, before completion!
                    },
                );
                let observed = match res {
                    Err(IncidentRetrievalError::Cancelled) => {
                        RestoreScenarioOutcome::CancelledCleanly
                    }
                    _ => RestoreScenarioOutcome::RestoredVerifiedComplete,
                };
                make_case(
                    kind,
                    RestoreScenarioOutcome::CancelledCleanly,
                    observed,
                    0,
                    0,
                    ContentDigest::sha256(b"cancelled-at-restore-boundary"),
                )
            }
        };
        if report.passed {
            cases_passed = cases_passed.saturating_add(1);
        }
        cases.push(report);
    }

    let mut receipt = RestoreFaultMatrixReceipt {
        format_version: RESTORE_FAULT_MATRIX_FORMAT_VERSION,
        matrix_id: matrix_id.to_owned(),
        seed,
        generation,
        executed_at_ns,
        cases,
        cases_passed,
        read_local_source: false,
        receipt_digest: ContentDigest::sha256(b"pending"),
    };
    receipt.receipt_digest = receipt.computed_digest();
    Ok(receipt)
}

fn make_case(
    kind: RestoreFaultKind,
    expected: RestoreScenarioOutcome,
    observed: RestoreScenarioOutcome,
    verified_objects: u32,
    verified_bytes: u64,
    witness_digest: ContentDigest,
) -> RestoreFaultCaseReport {
    RestoreFaultCaseReport {
        kind,
        expected,
        observed,
        verified_objects,
        verified_bytes,
        witness_digest,
        passed: expected == observed,
    }
}

pub use proof_suite::{
    EXCLUDED_DIMENSIONS, MinimizedReproducer, RESTORE_FAULT_MATRIX_CASE_DOMAIN,
    RESTORE_FAULT_MATRIX_PROOF_DOMAIN, RestoreFaultMatrixProof, RestoreMatrixCaseResult,
    RestoreMatrixProofError, RestoreMatrixScenario, verify_restore_matrix_proof,
};

pub mod proof_suite {
    //! Remote archive restore and fault matrix proof engine (`FSS-069` / `fss-x4a.13.9`).
    //!
    //! Composes the full `fss-object` archive stack — [`ChunkPolicy`] / [`plan_chunks`] (`FSS-067`),
    //! [`EncryptionContextManifest`] (`FSS-065`), [`RemoteProviderSimulator`] (`FSS-132`),
    //! [`InMemoryArchiveBackend`] & [`SimulatorArchiveBackend`] (`FSS-068`), [`InMemoryObjectStore`]
    //! (`FSS-062`), and [`retrieve_and_verify_incident`] / [`verify_retrieval_receipt`] — into a
    //! deterministic, repeatable, tamper-evident 14-scenario proof matrix with minimized reproducers,
    //! differential oracle-vs-simulator parity, explicit claim limits, and honest excluded dimensions.
    //!
    //! ## Proof discipline
    //!
    //! - Every scenario records exact expected vs observed [`IncidentRetrievalState`], typed error
    //!   code, `root_published` boolean, verified/missing/corrupt/lagging counts, backend/retry/byte
    //!   costs, simulator report digest, minimized reproducer parameters, and standalone verification
    //!   outcome.
    //! - Successful proof generation proves deterministic in-process & simulated-remote restore
    //!   semantics; it explicitly excludes live network S3 I/O, physical RaptorQ symbol coding, and
    //!   live HSM/KMS key unwrap, and NEVER grants effect authority or live-network durability claims.

    use std::collections::BTreeSet;
    use std::fmt;

    use fss_core::{CanonicalEncode, CanonicalEncoder, ContentDigest, Generation, TimestampNs};

    use crate::encryption::{CipherSuite, EncryptionContextManifest};
    use crate::incident_retrieval::simulator_engine::{
        CAP_INCIDENT_RETRIEVE, ERR_AUTHORITY, ERR_BASIS_DRIFT, ERR_BUDGET, ERR_CANCELLED,
        ERR_CORRUPT, ERR_CYCLE_OR_DEPTH, ERR_DURABILITY, ERR_ENCRYPTION, ERR_EXPIRED,
        ERR_INDETERMINATE, ERR_MISSING, ERR_PRIVACY, ERR_SECRET, ERR_STALE_GEN, ERR_TAMPER,
        ERR_WITNESS, EncryptionContextBinding, INCIDENT_RETRIEVAL_FORMAT_VERSION,
        InMemoryArchiveBackend, IncidentRetrievalAuthority, IncidentRetrievalRequest,
        IncidentRetrievalState, PrivacyRetrievalClass, RetrievalBudget, RetrievalCancelPoint,
        RetrievalCostRow, RetrievalRecoveryClass, SimulatorArchiveBackend,
        contains_secret_or_credential_pattern, retrieve_and_verify_incident,
        verify_retrieval_receipt,
    };
    use crate::planner::{ChunkPolicy, plan_chunks};
    use crate::provider::PublicationState;
    use crate::provider::remote_simulator::{
        FaultKind, FaultOperation, FaultRule, RemoteFaultSchedule, RemoteProviderSimulator,
        SimulatorLimits,
    };
    use crate::{InMemoryObjectStore, ObjectLimits, ObjectManifest};

    /// Canonical digest domain for one evaluated restore-matrix case (`SCHEMA-DOMAIN-RESTORE-FAULT-MATRIX-CASE-001`).
    pub const RESTORE_FAULT_MATRIX_CASE_DOMAIN: &str = "fss.restore_fault_matrix_case.v1";

    /// Canonical digest domain for the complete sealed matrix proof (`SCHEMA-DOMAIN-RESTORE-FAULT-MATRIX-PROOF-001`).
    pub const RESTORE_FAULT_MATRIX_PROOF_DOMAIN: &str = "fss.restore_fault_matrix_proof.v1";

    /// Durable format version for restore fault-matrix proof bundles.
    pub const RESTORE_FAULT_MATRIX_FORMAT_VERSION: u32 = 1;

    /// Exact excluded dimensions reported honestly on every proof bundle (never hidden).
    pub const EXCLUDED_DIMENSIONS: [&str; 3] = [
        "live_network_s3_endpoint_io",
        "physical_raptorq_erasure_coding",
        "live_kms_hsm_key_unwrap",
    ];

    /// Bounded deterministic scenario identifiers in canonical execution order.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum RestoreMatrixScenario {
        /// 1. Nominal nested-manifest diamond DAG with encryption + witness over clean simulator.
        NominalRestoreWithEncryptionAndWitness,
        /// 2. Differential parity: simple InMemory oracle vs RemoteProviderSimulator produce identical closure digest.
        DifferentialOracleVsSimulatorParity,
        /// 3. Eventual visibility lag (lag=3) -> Indeterminate -> advance epoch -> converges Verified matching oracle.
        EventualLagThenEpochConvergence,
        /// 4. Corrupt readback bit-flip -> QuarantinedCorrupt, root NOT published.
        CorruptReadbackBitFlipQuarantine,
        /// 5. Transient pre-effect outage within bounded retry limit -> recovers Verified matching oracle.
        TransientOutageBoundedRetryRecovery,
        /// 6. Persistent rate-limit exceeding bounded retry ceiling -> Indeterminate (no unbounded retry).
        RateLimitExhaustionIndeterminate,
        /// 7. Lost acknowledgement -> Indeterminate with explicit reconciliation guidance.
        LostAckAmbiguousStatePreserved,
        /// 8. Missing and terminally retired child -> PartialPreserved, valid siblings retained, root unpublished.
        PartialMissingAndRetiredChildRootLast,
        /// 9. Cooperative cancellation at all 6 cut points -> clean drain, zero root, resume converges Verified.
        CrashAndCancellationAtEveryCutPoint,
        /// 10. Encryption rotation (gen 1 -> 2) passes; uncovered leaf & stale generation fail closed.
        EncryptionRotationValidAndUncoveredRefusal,
        /// 11. Revoked capability, privacy denial, expiry, basis drift, stale gen/fence, and secret leak all Refused.
        AuthorityPrivacyExpiryBasisAndFenceRefusals,
        /// 12. Object, byte, op, and depth budget ceilings fail closed without publishing root.
        ResourcePressureBudgetAndDepthBounds,
        /// 13. Post-restore custody bit-flip, receipt tamper, and unlawful authority claim caught standalone.
        PostRestoreTamperAndRootBeforeCompleteDetection,
        /// 14. Durability floor (Visible < Durable) & witness failure preserve non-collapsed custody states.
        DurabilityFloorAndWitnessFailureNonCollapse,
    }

    impl RestoreMatrixScenario {
        /// Complete canonical 14-scenario roster.
        pub const ALL: [Self; 14] = [
            Self::NominalRestoreWithEncryptionAndWitness,
            Self::DifferentialOracleVsSimulatorParity,
            Self::EventualLagThenEpochConvergence,
            Self::CorruptReadbackBitFlipQuarantine,
            Self::TransientOutageBoundedRetryRecovery,
            Self::RateLimitExhaustionIndeterminate,
            Self::LostAckAmbiguousStatePreserved,
            Self::PartialMissingAndRetiredChildRootLast,
            Self::CrashAndCancellationAtEveryCutPoint,
            Self::EncryptionRotationValidAndUncoveredRefusal,
            Self::AuthorityPrivacyExpiryBasisAndFenceRefusals,
            Self::ResourcePressureBudgetAndDepthBounds,
            Self::PostRestoreTamperAndRootBeforeCompleteDetection,
            Self::DurabilityFloorAndWitnessFailureNonCollapse,
        ];

        /// Stable machine scenario identifier.
        #[must_use]
        pub const fn as_str(self) -> &'static str {
            match self {
                Self::NominalRestoreWithEncryptionAndWitness => {
                    "nominal_restore_with_encryption_and_witness"
                }
                Self::DifferentialOracleVsSimulatorParity => {
                    "differential_oracle_vs_simulator_parity"
                }
                Self::EventualLagThenEpochConvergence => "eventual_lag_then_epoch_convergence",
                Self::CorruptReadbackBitFlipQuarantine => "corrupt_readback_bit_flip_quarantine",
                Self::TransientOutageBoundedRetryRecovery => {
                    "transient_outage_bounded_retry_recovery"
                }
                Self::RateLimitExhaustionIndeterminate => "rate_limit_exhaustion_indeterminate",
                Self::LostAckAmbiguousStatePreserved => "lost_ack_ambiguous_state_preserved",
                Self::PartialMissingAndRetiredChildRootLast => {
                    "partial_missing_and_retired_child_root_last"
                }
                Self::CrashAndCancellationAtEveryCutPoint => {
                    "crash_and_cancellation_at_every_cut_point"
                }
                Self::EncryptionRotationValidAndUncoveredRefusal => {
                    "encryption_rotation_valid_and_uncovered_refusal"
                }
                Self::AuthorityPrivacyExpiryBasisAndFenceRefusals => {
                    "authority_privacy_expiry_basis_and_fence_refusals"
                }
                Self::ResourcePressureBudgetAndDepthBounds => {
                    "resource_pressure_budget_and_depth_bounds"
                }
                Self::PostRestoreTamperAndRootBeforeCompleteDetection => {
                    "post_restore_tamper_and_root_before_complete_detection"
                }
                Self::DurabilityFloorAndWitnessFailureNonCollapse => {
                    "durability_floor_and_witness_failure_non_collapse"
                }
            }
        }

        const fn tag(self) -> u8 {
            match self {
                Self::NominalRestoreWithEncryptionAndWitness => 1,
                Self::DifferentialOracleVsSimulatorParity => 2,
                Self::EventualLagThenEpochConvergence => 3,
                Self::CorruptReadbackBitFlipQuarantine => 4,
                Self::TransientOutageBoundedRetryRecovery => 5,
                Self::RateLimitExhaustionIndeterminate => 6,
                Self::LostAckAmbiguousStatePreserved => 7,
                Self::PartialMissingAndRetiredChildRootLast => 8,
                Self::CrashAndCancellationAtEveryCutPoint => 9,
                Self::EncryptionRotationValidAndUncoveredRefusal => 10,
                Self::AuthorityPrivacyExpiryBasisAndFenceRefusals => 11,
                Self::ResourcePressureBudgetAndDepthBounds => 12,
                Self::PostRestoreTamperAndRootBeforeCompleteDetection => 13,
                Self::DurabilityFloorAndWitnessFailureNonCollapse => 14,
            }
        }
    }

    /// Deterministic minimized reproducer metadata for one matrix case.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct MinimizedReproducer {
        /// Scenario identity.
        pub scenario: String,
        /// Exact PRNG seed.
        pub seed: u64,
        /// Injected fault summary (secret-free).
        pub fault_summary: String,
        /// Exact cargo test invocation reproducing this case.
        pub repro_command: String,
    }

    /// Sealed result record for one executed scenario in the restore/fault matrix.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct RestoreMatrixCaseResult {
        /// Scenario identifier.
        pub scenario: RestoreMatrixScenario,
        /// Deterministic seed bound to this case.
        pub seed: u64,
        /// True iff all expected assertions, state checks, and standalone verifications passed.
        pub passed: bool,
        /// Expected primary terminal state.
        pub expected_state: IncidentRetrievalState,
        /// Observed primary terminal state.
        pub observed_state: IncidentRetrievalState,
        /// Observed typed error code (if any).
        pub observed_error_code: Option<String>,
        /// Whether the target verification store published a manifest root on the primary attempt.
        pub root_published: bool,
        /// True iff closure digest matched the clean deterministic oracle (for convergent scenarios).
        pub matches_oracle_closure: bool,
        /// True iff `verify_retrieval_receipt` verified all sub-checks cleanly.
        pub standalone_verified: bool,
        /// Optional simulator report digest when executed against `RemoteProviderSimulator`.
        pub simulator_report_digest: Option<ContentDigest>,
        /// Primary sealed receipt digest.
        pub receipt_digest: ContentDigest,
        /// Accumulated backend, retry, object, and byte cost row for this case.
        pub cost: RetrievalCostRow,
        /// Number of sub-assertions checked in this scenario.
        pub subchecks_passed: u32,
        /// Secret-free diagnostic summary.
        pub detail: String,
        /// Minimized deterministic reproducer.
        pub reproducer: MinimizedReproducer,
        /// Canonical SHA-256 digest sealing this case record.
        pub case_digest: ContentDigest,
    }

    impl RestoreMatrixCaseResult {
        /// Recomputes canonical case digest over all fields except `case_digest`.
        #[must_use]
        pub fn compute_digest(&self) -> ContentDigest {
            let mut enc = CanonicalEncoder::new();
            enc.text(RESTORE_FAULT_MATRIX_CASE_DOMAIN);
            enc.u8(self.scenario.tag());
            enc.u64(self.seed);
            enc.bool(self.passed);
            enc.text(self.expected_state.as_str());
            enc.text(self.observed_state.as_str());
            match &self.observed_error_code {
                Some(c) => {
                    enc.bool(true);
                    enc.text(c);
                }
                None => enc.bool(false),
            }
            enc.bool(self.root_published);
            enc.bool(self.matches_oracle_closure);
            enc.bool(self.standalone_verified);
            match self.simulator_report_digest {
                Some(d) => {
                    enc.bool(true);
                    enc.digest(d);
                }
                None => enc.bool(false),
            }
            enc.digest(self.receipt_digest);
            enc.u64(self.cost.backend_ops);
            enc.u64(self.cost.retries_performed);
            enc.u64(self.cost.objects_verified);
            enc.u64(self.cost.objects_reused_dedup);
            enc.u64(self.cost.bytes_fetched);
            enc.u64(self.cost.bytes_verified);
            enc.u64(self.cost.witnesses_verified);
            enc.u32(self.subchecks_passed);
            enc.text(&self.detail);
            enc.text(&self.reproducer.scenario);
            enc.u64(self.reproducer.seed);
            enc.text(&self.reproducer.fault_summary);
            enc.text(&self.reproducer.repro_command);
            ContentDigest::sha256(&enc.finish())
        }
    }

    /// Complete sealed remote archive restore & fault matrix proof artifact (`FSS-069`).
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct RestoreFaultMatrixProof {
        /// Format version ([`RESTORE_FAULT_MATRIX_FORMAT_VERSION`]).
        pub format_version: u32,
        /// Stable bead identity (`fss-x4a.13.9`).
        pub bead_id: String,
        /// Stable requirement identity (`FSS-069`).
        pub ref_id: String,
        /// Root deterministic seed.
        pub seed: u64,
        /// Governing ContractBasis digest.
        pub contract_basis_digest: ContentDigest,
        /// Chunk-plan digest produced by `FSS-067` planner (`plan_chunks`).
        pub chunk_plan_digest: ContentDigest,
        /// Reference oracle closure digest verified across all convergent scenarios.
        pub oracle_closure_digest: ContentDigest,
        /// Total matrix scenarios executed.
        pub total_cases: usize,
        /// Number of scenarios passing all invariants.
        pub passed_cases: usize,
        /// Number of scenarios failing any invariant.
        pub failed_cases: usize,
        /// Ordered per-scenario sealed results.
        pub cases: Vec<RestoreMatrixCaseResult>,
        /// Aggregate cost row across the entire campaign.
        pub total_cost: RetrievalCostRow,
        /// Honest excluded dimensions (never omitted).
        pub excluded_dimensions: Vec<String>,
        /// Explicit claim boundary description.
        pub claim_limits: String,
        /// Explicit non-authority marker: never grants effect authority.
        pub grants_effect_authority: bool,
        /// Explicit non-authority marker: never certifies live-network durability.
        pub certifies_live_network_durability: bool,
        /// Canonical SHA-256 digest sealing the complete proof bundle.
        pub proof_digest: ContentDigest,
    }

    impl RestoreFaultMatrixProof {
        /// Recomputes canonical SHA-256 proof digest over all fields except `proof_digest`.
        #[must_use]
        pub fn compute_digest(&self) -> ContentDigest {
            let mut enc = CanonicalEncoder::new();
            enc.text(RESTORE_FAULT_MATRIX_PROOF_DOMAIN);
            enc.u32(self.format_version);
            enc.text(&self.bead_id);
            enc.text(&self.ref_id);
            enc.u64(self.seed);
            enc.digest(self.contract_basis_digest);
            enc.digest(self.chunk_plan_digest);
            enc.digest(self.oracle_closure_digest);
            enc.u64(self.total_cases as u64);
            enc.u64(self.passed_cases as u64);
            enc.u64(self.failed_cases as u64);
            enc.u64(self.cases.len() as u64);
            for c in &self.cases {
                enc.digest(c.case_digest);
            }
            enc.u64(self.total_cost.backend_ops);
            enc.u64(self.total_cost.retries_performed);
            enc.u64(self.total_cost.objects_verified);
            enc.u64(self.total_cost.objects_reused_dedup);
            enc.u64(self.total_cost.bytes_fetched);
            enc.u64(self.total_cost.bytes_verified);
            enc.u64(self.total_cost.witnesses_verified);
            enc.u64(self.excluded_dimensions.len() as u64);
            for dim in &self.excluded_dimensions {
                enc.text(dim);
            }
            enc.text(&self.claim_limits);
            enc.bool(self.grants_effect_authority);
            enc.bool(self.certifies_live_network_durability);
            ContentDigest::sha256(&enc.finish())
        }

        /// Emits a bounded secret-free JSON-lines summary record for E2E & qualification logs.
        #[must_use]
        pub fn to_jsonl_line(&self, repro_cmd: &str) -> String {
            format!(
                concat!(
                    "{{\"schema\":\"{}\",\"bead\":\"{}\",\"ref\":\"{}\",\"seed\":{},",
                    "\"contract_basis\":\"{}\",\"chunk_plan_digest\":\"{}\",",
                    "\"oracle_closure_digest\":\"{}\",\"total_cases\":{},\"passed_cases\":{},",
                    "\"failed_cases\":{},\"cost\":{{\"backend_ops\":{},\"retries\":{},",
                    "\"objects_verified\":{},\"objects_reused_dedup\":{},\"bytes_fetched\":{},",
                    "\"bytes_verified\":{},\"witnesses_verified\":{}}},",
                    "\"excluded_dimensions\":[\"{}\",\"{}\",\"{}\"],",
                    "\"grants_effect_authority\":{},\"certifies_live_network_durability\":{},",
                    "\"proof_digest\":\"{}\",\"repro\":\"{}\"}}"
                ),
                RESTORE_FAULT_MATRIX_PROOF_DOMAIN,
                self.bead_id,
                self.ref_id,
                self.seed,
                self.contract_basis_digest,
                self.chunk_plan_digest,
                self.oracle_closure_digest,
                self.total_cases,
                self.passed_cases,
                self.failed_cases,
                self.total_cost.backend_ops,
                self.total_cost.retries_performed,
                self.total_cost.objects_verified,
                self.total_cost.objects_reused_dedup,
                self.total_cost.bytes_fetched,
                self.total_cost.bytes_verified,
                self.total_cost.witnesses_verified,
                EXCLUDED_DIMENSIONS[0],
                EXCLUDED_DIMENSIONS[1],
                EXCLUDED_DIMENSIONS[2],
                self.grants_effect_authority,
                self.certifies_live_network_durability,
                self.proof_digest,
                repro_cmd,
            )
        }
    }

    /// Standalone verification error returned by [`verify_restore_matrix_proof`].
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub struct RestoreMatrixProofError {
        /// Stable diagnostic code.
        pub code: &'static str,
        /// Secret-free diagnostic explanation.
        pub detail: String,
    }

    impl fmt::Display for RestoreMatrixProofError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }

    impl std::error::Error for RestoreMatrixProofError {}

    struct MatrixCorpus {
        leaf_a: (ContentDigest, Vec<u8>),
        leaf_b: (ContentDigest, Vec<u8>),
        shared_leaf: (ContentDigest, Vec<u8>),
        metadata: (ContentDigest, Vec<u8>),
        nested_manifest: ObjectManifest,
        nested_bytes: Vec<u8>,
        root_manifest: ObjectManifest,
        root_bytes: Vec<u8>,
        enc_genesis: EncryptionContextManifest,
        enc_rotated: EncryptionContextManifest,
        chunk_plan_digest: ContentDigest,
    }

    fn build_corpus(seed: u64) -> Result<MatrixCorpus, String> {
        // Exercise FSS-067 planner on a deterministic 16 MiB synthetic incident payload under 5 MiB parts.
        let policy = ChunkPolicy {
            part_size: 5 * 1024 * 1024,
        };
        let plan = plan_chunks(16 * 1024 * 1024, policy).map_err(|e| e.to_string())?;
        let chunk_plan_digest = plan.digest();

        let a_bytes = format!("fss-069-seed-{seed}-cam01-segment-part0").into_bytes();
        let b_bytes = format!("fss-069-seed-{seed}-cam02-segment-part1").into_bytes();
        let s_bytes = format!("fss-069-seed-{seed}-shared-clock-sidecar").into_bytes();
        let m_bytes =
            format!("fss-069-seed-{seed}-incident-meta-plan-{chunk_plan_digest}").into_bytes();

        let leaf_a = ContentDigest::sha256(&a_bytes);
        let leaf_b = ContentDigest::sha256(&b_bytes);
        let shared_leaf = ContentDigest::sha256(&s_bytes);
        let metadata = ContentDigest::sha256(&m_bytes);

        let nested_manifest =
            ObjectManifest::new("fss.archive_restore_sub.v1", [leaf_b, shared_leaf], None)
                .map_err(|e| e.to_string())?;
        let nested_bytes = nested_manifest.canonical_bytes();

        let root_manifest = ObjectManifest::new(
            "fss.archive_restore_root.v1",
            [leaf_a, shared_leaf, nested_manifest.root()],
            Some(metadata),
        )
        .map_err(|e| e.to_string())?;
        let root_bytes = root_manifest.canonical_bytes();

        let enc_genesis = EncryptionContextManifest::genesis(
            CipherSuite::Aes256Gcm,
            "kms-key:archive-restore-gen1",
            [0x33u8; 16],
            vec![leaf_a, leaf_b, shared_leaf, metadata],
        )
        .map_err(|e| e.to_string())?;
        let enc_rotated = enc_genesis
            .rotate(
                CipherSuite::ChaCha20Poly1305,
                "kms-key:archive-restore-gen2",
                [0x77u8; 16],
                vec![leaf_a, leaf_b, shared_leaf, metadata],
                Generation::from_u64(2),
            )
            .map_err(|e| e.to_string())?;

        Ok(MatrixCorpus {
            leaf_a: (leaf_a, a_bytes),
            leaf_b: (leaf_b, b_bytes),
            shared_leaf: (shared_leaf, s_bytes),
            metadata: (metadata, m_bytes),
            nested_manifest,
            nested_bytes,
            root_manifest,
            root_bytes,
            enc_genesis,
            enc_rotated,
            chunk_plan_digest,
        })
    }

    fn seed_in_memory(corpus: &MatrixCorpus, state: PublicationState) -> InMemoryArchiveBackend {
        let mut b = InMemoryArchiveBackend::new();
        let copies = if state.rank() >= PublicationState::Replicated.rank() {
            2
        } else {
            1
        };
        b.put_object(&corpus.leaf_a.1, state, copies);
        b.put_object(&corpus.leaf_b.1, state, copies);
        b.put_object(&corpus.shared_leaf.1, state, copies);
        b.put_object(&corpus.metadata.1, state, copies);
        b.put_manifest(&corpus.nested_manifest, state, copies);
        b.put_manifest(&corpus.root_manifest, state, copies);
        b
    }

    fn seed_simulator(
        corpus: &MatrixCorpus,
        schedule: RemoteFaultSchedule,
        state: PublicationState,
    ) -> Result<RemoteProviderSimulator, String> {
        let mut sim = RemoteProviderSimulator::new(SimulatorLimits::default(), schedule)
            .map_err(|e| e.to_string())?;
        SimulatorArchiveBackend::seed_object(&mut sim, &corpus.leaf_a.1, state)?;
        SimulatorArchiveBackend::seed_object(&mut sim, &corpus.leaf_b.1, state)?;
        SimulatorArchiveBackend::seed_object(&mut sim, &corpus.shared_leaf.1, state)?;
        SimulatorArchiveBackend::seed_object(&mut sim, &corpus.metadata.1, state)?;
        SimulatorArchiveBackend::seed_object(&mut sim, &corpus.nested_bytes, state)?;
        SimulatorArchiveBackend::seed_object(&mut sim, &corpus.root_bytes, state)?;
        Ok(sim)
    }

    fn make_request(
        corpus: &MatrixCorpus,
        basis: ContentDigest,
        req_id: &str,
        with_enc: bool,
    ) -> IncidentRetrievalRequest {
        let mut nested = BTreeSet::new();
        nested.insert(corpus.nested_manifest.root());
        IncidentRetrievalRequest {
            format_version: INCIDENT_RETRIEVAL_FORMAT_VERSION,
            incident_id: "INC-FSS069-MATRIX".to_owned(),
            request_id: req_id.to_owned(),
            root_digest: corpus.root_manifest.root(),
            expected_manifest_kind: Some("fss.archive_restore_root.v1".to_owned()),
            declared_nested_manifests: nested,
            expected_contract_basis_digest: basis,
            min_publication_state: PublicationState::Durable,
            require_retrievability_witness: true,
            encryption_binding: with_enc.then(|| EncryptionContextBinding {
                expected_manifest_digest: corpus.enc_genesis.digest(),
                expected_suite: CipherSuite::Aes256Gcm,
                expected_key_id: "kms-key:archive-restore-gen1".to_owned(),
                expected_generation: Generation::GENESIS,
                manifest: corpus.enc_genesis.clone(),
                expected_predecessor: None,
            }),
            budget: RetrievalBudget::default(),
        }
    }

    fn make_authority(basis: ContentDigest) -> IncidentRetrievalAuthority {
        IncidentRetrievalAuthority {
            principal: "principal:fss069-restore-auditor".to_owned(),
            capability: CAP_INCIDENT_RETRIEVE.to_owned(),
            capability_active: true,
            privacy_projection: PrivacyRetrievalClass::AuthorizedOperatorRedacted,
            contract_basis_digest: basis,
            expected_authority_generation: 5,
            active_authority_generation: 5,
            lease_fence: 20,
            active_lease_fence: 20,
            now: TimestampNs(1_760_100_000_000_000_000),
            expires_at: TimestampNs(1_760_200_000_000_000_000),
            cancel_at: None,
        }
    }

    fn add_cost(total: &mut RetrievalCostRow, delta: RetrievalCostRow) {
        total.backend_ops = total.backend_ops.saturating_add(delta.backend_ops);
        total.retries_performed = total
            .retries_performed
            .saturating_add(delta.retries_performed);
        total.objects_verified = total
            .objects_verified
            .saturating_add(delta.objects_verified);
        total.objects_reused_dedup = total
            .objects_reused_dedup
            .saturating_add(delta.objects_reused_dedup);
        total.bytes_fetched = total.bytes_fetched.saturating_add(delta.bytes_fetched);
        total.bytes_verified = total.bytes_verified.saturating_add(delta.bytes_verified);
        total.witnesses_verified = total
            .witnesses_verified
            .saturating_add(delta.witnesses_verified);
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_case(
        scenario: RestoreMatrixScenario,
        seed: u64,
        passed: bool,
        expected_state: IncidentRetrievalState,
        observed_state: IncidentRetrievalState,
        observed_error_code: Option<String>,
        root_published: bool,
        matches_oracle_closure: bool,
        standalone_verified: bool,
        simulator_report_digest: Option<ContentDigest>,
        receipt_digest: ContentDigest,
        cost: RetrievalCostRow,
        subchecks_passed: u32,
        detail: impl Into<String>,
        fault_summary: impl Into<String>,
    ) -> RestoreMatrixCaseResult {
        let reproducer = MinimizedReproducer {
            scenario: scenario.as_str().to_owned(),
            seed,
            fault_summary: fault_summary.into(),
            repro_command: format!(
                "cargo test --locked --offline -p fss-object --test restore_fault_matrix_contract -- --nocapture # scenario={} seed={seed}",
                scenario.as_str()
            ),
        };
        let mut rec = RestoreMatrixCaseResult {
            scenario,
            seed,
            passed,
            expected_state,
            observed_state,
            observed_error_code,
            root_published,
            matches_oracle_closure,
            standalone_verified,
            simulator_report_digest,
            receipt_digest,
            cost,
            subchecks_passed,
            detail: detail.into(),
            reproducer,
            case_digest: ContentDigest::sha256(b"unsealed-matrix-case"),
        };
        rec.case_digest = rec.compute_digest();
        rec
    }

    /// Runs the complete deterministic 14-scenario `FSS-069` remote archive restore & fault matrix.
    pub fn run_restore_fault_matrix(
        seed: u64,
        contract_basis_digest: ContentDigest,
    ) -> Result<RestoreFaultMatrixProof, String> {
        let corpus = build_corpus(seed)?;
        let auth = make_authority(contract_basis_digest);

        // Compute canonical oracle reference closure digest once via deterministic InMemory backend.
        let oracle_req = make_request(&corpus, contract_basis_digest, "req:oracle-ref", true);
        let mut oracle_backend = seed_in_memory(&corpus, PublicationState::Replicated);
        let mut oracle_store = InMemoryObjectStore::new(ObjectLimits::default());
        let oracle_rep = retrieve_and_verify_incident(
            &oracle_req,
            &auth,
            &mut oracle_backend,
            &mut oracle_store,
        );
        let oracle_closure_digest = oracle_rep
            .closure_digest
            .ok_or_else(|| format!("reference oracle failed: {:?}", oracle_rep.error_code))?;
        verify_retrieval_receipt(&oracle_rep, &oracle_store).map_err(|e| e.to_string())?;

        let mut cases = Vec::with_capacity(RestoreMatrixScenario::ALL.len());
        let mut total_cost = RetrievalCostRow::default();

        // 1. NominalRestoreWithEncryptionAndWitness
        {
            let s = seed.wrapping_add(1);
            let req = make_request(&corpus, contract_basis_digest, "req:s01-nominal", true);
            let mut sim = seed_simulator(
                &corpus,
                RemoteFaultSchedule::clean(s),
                PublicationState::Replicated,
            )?;
            let mut store = InMemoryObjectStore::new(ObjectLimits::default());
            let rep = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut store)
            };
            let sv = verify_retrieval_receipt(&rep, &store).is_ok();
            let parity = rep.closure_digest == Some(oracle_closure_digest);
            let passed = rep.state == IncidentRetrievalState::Verified
                && rep.root_published
                && rep.verified_objects.len() == 6
                && rep.cost.objects_reused_dedup == 1
                && rep.witnesses.len() == 6
                && parity
                && sv;
            add_cost(&mut total_cost, rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::NominalRestoreWithEncryptionAndWitness,
                s,
                passed,
                IncidentRetrievalState::Verified,
                rep.state,
                rep.error_code,
                rep.root_published,
                parity,
                sv,
                Some(sim.report().scenario_digest),
                rep.receipt_digest,
                rep.cost,
                6,
                "clean nested-DAG restore with encryption and 6 retrievability witnesses",
                "none",
            ));
        }

        // 2. DifferentialOracleVsSimulatorParity
        {
            let s = seed.wrapping_add(2);
            let req = make_request(&corpus, contract_basis_digest, "req:s02-diff", true);
            let mut mem_b = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut mem_store = InMemoryObjectStore::new(ObjectLimits::default());
            let mem_rep = retrieve_and_verify_incident(&req, &auth, &mut mem_b, &mut mem_store);

            let mut sim = seed_simulator(
                &corpus,
                RemoteFaultSchedule::clean(s),
                PublicationState::Replicated,
            )?;
            let mut sim_store = InMemoryObjectStore::new(ObjectLimits::default());
            let sim_rep = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut sim_store)
            };
            let sv = verify_retrieval_receipt(&mem_rep, &mem_store).is_ok()
                && verify_retrieval_receipt(&sim_rep, &sim_store).is_ok();
            let parity = mem_rep.closure_digest == sim_rep.closure_digest
                && sim_rep.closure_digest == Some(oracle_closure_digest);
            let passed = parity && sv && mem_rep.receipt_digest == sim_rep.receipt_digest;
            add_cost(&mut total_cost, sim_rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::DifferentialOracleVsSimulatorParity,
                s,
                passed,
                IncidentRetrievalState::Verified,
                sim_rep.state,
                sim_rep.error_code,
                sim_rep.root_published,
                parity,
                sv,
                Some(sim.report().scenario_digest),
                sim_rep.receipt_digest,
                sim_rep.cost,
                4,
                "bit-identical closure and receipt digests between InMemory oracle and RemoteProviderSimulator",
                "none (differential clean schedule)",
            ));
        }

        // 3. EventualLagThenEpochConvergence
        {
            let s = seed.wrapping_add(3);
            let req = make_request(&corpus, contract_basis_digest, "req:s03-lag", true);
            let mut sched = RemoteFaultSchedule::clean(s);
            sched.default_visibility_lag = 3;
            let mut sim = seed_simulator(&corpus, sched, PublicationState::Replicated)?;

            let mut store0 = InMemoryObjectStore::new(ObjectLimits::default());
            let rep0 = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut store0)
            };
            let sv0 = verify_retrieval_receipt(&rep0, &store0).is_ok();

            sim.advance_epoch(3);
            let mut store1 = InMemoryObjectStore::new(ObjectLimits::default());
            let rep1 = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut store1)
            };
            let sv1 = verify_retrieval_receipt(&rep1, &store1).is_ok();
            let parity = rep1.closure_digest == Some(oracle_closure_digest);
            let passed = rep0.state == IncidentRetrievalState::Indeterminate
                && rep0.error_code.as_deref() == Some(ERR_INDETERMINATE)
                && rep0.recovery_class == RetrievalRecoveryClass::ReconcileEventualLag
                && !rep0.root_published
                && rep1.state == IncidentRetrievalState::Verified
                && rep1.root_published
                && parity
                && sv0
                && sv1;
            let mut c = rep0.cost;
            add_cost(&mut c, rep1.cost);
            add_cost(&mut total_cost, c);
            cases.push(seal_case(
                RestoreMatrixScenario::EventualLagThenEpochConvergence,
                s,
                passed,
                IncidentRetrievalState::Indeterminate,
                rep0.state,
                rep0.error_code,
                rep0.root_published,
                parity,
                sv0 && sv1,
                Some(sim.report().scenario_digest),
                rep1.receipt_digest,
                c,
                6,
                "lag=3 produced Indeterminate with unpublished root; epoch+3 converged to oracle closure",
                "default_visibility_lag=3",
            ));
        }

        // 4. CorruptReadbackBitFlipQuarantine
        {
            let s = seed.wrapping_add(4);
            let req = make_request(&corpus, contract_basis_digest, "req:s04-corrupt", true);
            let mut sched = RemoteFaultSchedule::clean(s);
            sched.rules.push(
                FaultRule::always(FaultOperation::GetObject, FaultKind::CorruptReadback)
                    .for_digest(corpus.leaf_b.0),
            );
            let mut sim = seed_simulator(&corpus, sched, PublicationState::Replicated)?;
            let mut store = InMemoryObjectStore::new(ObjectLimits::default());
            let rep = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut store)
            };
            let sv = verify_retrieval_receipt(&rep, &store).is_ok();
            let passed = rep.state == IncidentRetrievalState::QuarantinedCorrupt
                && rep.error_code.as_deref() == Some(ERR_CORRUPT)
                && !rep.root_published
                && store.published_manifest_count() == 0
                && sv;
            add_cost(&mut total_cost, rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::CorruptReadbackBitFlipQuarantine,
                s,
                passed,
                IncidentRetrievalState::QuarantinedCorrupt,
                rep.state,
                rep.error_code,
                rep.root_published,
                false,
                sv,
                Some(sim.report().scenario_digest),
                rep.receipt_digest,
                rep.cost,
                5,
                "bit-flip on child leaf quarantined corrupt readback with 0 published manifests",
                "CorruptReadback(leaf_b)",
            ));
        }

        // 5. TransientOutageBoundedRetryRecovery
        {
            let s = seed.wrapping_add(5);
            let req = make_request(&corpus, contract_basis_digest, "req:s05-retry", true);
            let mut sched = RemoteFaultSchedule::clean(s);
            sched.rules.push(FaultRule::on_nth(
                FaultOperation::GetObject,
                2,
                FaultKind::FailBeforeEffect,
            ));
            sched.rules.push(FaultRule::on_nth(
                FaultOperation::GetObject,
                3,
                FaultKind::FailBeforeEffect,
            ));
            let mut sim = seed_simulator(&corpus, sched, PublicationState::Replicated)?;
            let mut store = InMemoryObjectStore::new(ObjectLimits::default());
            let rep = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut store)
            };
            let sv = verify_retrieval_receipt(&rep, &store).is_ok();
            let parity = rep.closure_digest == Some(oracle_closure_digest);
            let passed = rep.state == IncidentRetrievalState::Verified
                && rep.root_published
                && rep.cost.retries_performed == 2
                && parity
                && sv;
            add_cost(&mut total_cost, rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::TransientOutageBoundedRetryRecovery,
                s,
                passed,
                IncidentRetrievalState::Verified,
                rep.state,
                rep.error_code,
                rep.root_published,
                parity,
                sv,
                Some(sim.report().scenario_digest),
                rep.receipt_digest,
                rep.cost,
                5,
                "2 injected pre-effect outages recovered via bounded retry to exact oracle closure",
                "FailBeforeEffect(call 2 & 3)",
            ));
        }

        // 6. RateLimitExhaustionIndeterminate
        {
            let s = seed.wrapping_add(6);
            let req = make_request(&corpus, contract_basis_digest, "req:s06-ratelimit", true);
            let mut sched = RemoteFaultSchedule::clean(s);
            sched.rules.push(
                FaultRule::always(FaultOperation::GetObject, FaultKind::ThrottleRateLimit)
                    .for_digest(corpus.leaf_a.0),
            );
            let mut sim = seed_simulator(&corpus, sched, PublicationState::Replicated)?;
            let mut store = InMemoryObjectStore::new(ObjectLimits::default());
            let rep = {
                let mut b = SimulatorArchiveBackend::new(&mut sim);
                retrieve_and_verify_incident(&req, &auth, &mut b, &mut store)
            };
            let sv = verify_retrieval_receipt(&rep, &store).is_ok();
            let passed = rep.state == IncidentRetrievalState::Indeterminate
                && rep.error_code.as_deref() == Some(ERR_INDETERMINATE)
                && rep.recovery_class == RetrievalRecoveryClass::BackoffAndRetry
                && rep.cost.retries_performed == u64::from(req.budget.max_retries_per_object)
                && !rep.root_published
                && sv;
            add_cost(&mut total_cost, rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::RateLimitExhaustionIndeterminate,
                s,
                passed,
                IncidentRetrievalState::Indeterminate,
                rep.state,
                rep.error_code,
                rep.root_published,
                false,
                sv,
                Some(sim.report().scenario_digest),
                rep.receipt_digest,
                rep.cost,
                5,
                "persistent 429/503 stopped at bounded max_retries_per_object and preserved root-last",
                "ThrottleRateLimit(leaf_a, always)",
            ));
        }

        // 7. LostAckAmbiguousStatePreserved
        {
            let s = seed.wrapping_add(7);
            let req = make_request(&corpus, contract_basis_digest, "req:s07-lostack", true);
            let mut mem_b = seed_in_memory(&corpus, PublicationState::Replicated);
            mem_b.inject_lost_ack(corpus.shared_leaf.0);
            let mut store = InMemoryObjectStore::new(ObjectLimits::default());
            let rep = retrieve_and_verify_incident(&req, &auth, &mut mem_b, &mut store);
            let sv = verify_retrieval_receipt(&rep, &store).is_ok();
            let passed = rep.state == IncidentRetrievalState::Indeterminate
                && rep.error_code.as_deref() == Some(ERR_INDETERMINATE)
                && rep.recovery_class == RetrievalRecoveryClass::ReconcileEventualLag
                && !rep.root_published
                && sv;
            add_cost(&mut total_cost, rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::LostAckAmbiguousStatePreserved,
                s,
                passed,
                IncidentRetrievalState::Indeterminate,
                rep.state,
                rep.error_code,
                rep.root_published,
                false,
                sv,
                None,
                rep.receipt_digest,
                rep.cost,
                5,
                "lost acknowledgement preserved explicit Indeterminate outcome with zero root publication",
                "LostAcknowledgement(shared_leaf)",
            ));
        }

        // 8. PartialMissingAndRetiredChildRootLast
        {
            let s = seed.wrapping_add(8);
            let req = make_request(&corpus, contract_basis_digest, "req:s08-partial", false);
            let mut b_miss = seed_in_memory(&corpus, PublicationState::Replicated);
            b_miss.inject_missing(corpus.leaf_b.0);
            let mut s_miss = InMemoryObjectStore::new(ObjectLimits::default());
            let r_miss = retrieve_and_verify_incident(&req, &auth, &mut b_miss, &mut s_miss);

            let mut b_ret = seed_in_memory(&corpus, PublicationState::Replicated);
            b_ret.set_state(corpus.metadata.0, PublicationState::Retired);
            let mut s_ret = InMemoryObjectStore::new(ObjectLimits::default());
            let r_ret = retrieve_and_verify_incident(&req, &auth, &mut b_ret, &mut s_ret);

            let sv = verify_retrieval_receipt(&r_miss, &s_miss).is_ok()
                && verify_retrieval_receipt(&r_ret, &s_ret).is_ok();
            let passed = r_miss.state == IncidentRetrievalState::PartialPreserved
                && r_miss.error_code.as_deref() == Some(ERR_MISSING)
                && !r_miss.root_published
                && s_miss.published_manifest_count() == 0
                && r_ret.state == IncidentRetrievalState::PartialPreserved
                && r_ret.error_code.as_deref() == Some(ERR_MISSING)
                && !r_ret.root_published
                && sv;
            let mut c = r_miss.cost;
            add_cost(&mut c, r_ret.cost);
            add_cost(&mut total_cost, c);
            cases.push(seal_case(
                RestoreMatrixScenario::PartialMissingAndRetiredChildRootLast,
                s,
                passed,
                IncidentRetrievalState::PartialPreserved,
                r_miss.state,
                r_miss.error_code,
                r_miss.root_published,
                false,
                sv,
                None,
                r_miss.receipt_digest,
                c,
                6,
                "missing and retired children preserved valid staged siblings without publishing root",
                "Missing(leaf_b) + Retired(metadata)",
            ));
        }

        // 9. CrashAndCancellationAtEveryCutPoint
        {
            let s = seed.wrapping_add(9);
            let req = make_request(&corpus, contract_basis_digest, "req:s09-cancel", true);
            let checkpoints = [
                RetrievalCancelPoint::BeforeFetch,
                RetrievalCancelPoint::AfterRootManifestFetch,
                RetrievalCancelPoint::AfterChildFetch(0),
                RetrievalCancelPoint::AfterChildFetch(2),
                RetrievalCancelPoint::BeforeWitnessVerification,
                RetrievalCancelPoint::BeforeRootPublish,
            ];
            let mut all_clean = true;
            let mut total_c = RetrievalCostRow::default();
            let mut last_rep = None;
            for cp in checkpoints {
                let mut b = seed_in_memory(&corpus, PublicationState::Replicated);
                let mut a = auth.clone();
                a.cancel_at = Some(cp);
                let mut st = InMemoryObjectStore::new(ObjectLimits::default());
                let r = retrieve_and_verify_incident(&req, &a, &mut b, &mut st);
                if r.state != IncidentRetrievalState::Cancelled
                    || r.error_code.as_deref() != Some(ERR_CANCELLED)
                    || r.root_published
                    || st.published_manifest_count() != 0
                    || verify_retrieval_receipt(&r, &st).is_err()
                {
                    all_clean = false;
                }
                add_cost(&mut total_c, r.cost);
                // Prove clean resume into the SAME partially staged store converges to exact oracle closure!
                let mut b_resume = seed_in_memory(&corpus, PublicationState::Replicated);
                let r_resume = retrieve_and_verify_incident(&req, &auth, &mut b_resume, &mut st);
                if r_resume.state != IncidentRetrievalState::Verified
                    || r_resume.closure_digest != Some(oracle_closure_digest)
                    || verify_retrieval_receipt(&r_resume, &st).is_err()
                {
                    all_clean = false;
                }
                add_cost(&mut total_c, r_resume.cost);
                last_rep = Some(r);
            }
            let lr = last_rep.ok_or_else(|| "missing cancel receipt".to_owned())?;
            add_cost(&mut total_cost, total_c);
            cases.push(seal_case(
                RestoreMatrixScenario::CrashAndCancellationAtEveryCutPoint,
                s,
                all_clean,
                IncidentRetrievalState::Cancelled,
                lr.state,
                lr.error_code,
                lr.root_published,
                all_clean,
                all_clean,
                None,
                lr.receipt_digest,
                total_c,
                12,
                "all 6 cancel cut-points drained with 0 published roots and resumed cleanly to oracle closure",
                "cancel_at=all_6_checkpoints",
            ));
        }

        // 10. EncryptionRotationValidAndUncoveredRefusal
        {
            let s = seed.wrapping_add(10);
            let mut req_rot =
                make_request(&corpus, contract_basis_digest, "req:s10-enc-rot", false);
            req_rot.encryption_binding = Some(EncryptionContextBinding {
                expected_manifest_digest: corpus.enc_rotated.digest(),
                expected_suite: CipherSuite::ChaCha20Poly1305,
                expected_key_id: "kms-key:archive-restore-gen2".to_owned(),
                expected_generation: Generation::from_u64(2),
                manifest: corpus.enc_rotated.clone(),
                expected_predecessor: Some(corpus.enc_genesis.clone()),
            });
            let mut b1 = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st1 = InMemoryObjectStore::new(ObjectLimits::default());
            let r1 = retrieve_and_verify_incident(&req_rot, &auth, &mut b1, &mut st1);

            let uncov = EncryptionContextManifest::genesis(
                CipherSuite::Aes256Gcm,
                "kms-key:uncovered",
                [0x12u8; 16],
                vec![corpus.leaf_a.0, corpus.shared_leaf.0, corpus.metadata.0],
            )
            .map_err(|e| e.to_string())?;
            let mut req_bad =
                make_request(&corpus, contract_basis_digest, "req:s10-enc-bad", false);
            req_bad.encryption_binding = Some(EncryptionContextBinding {
                expected_manifest_digest: uncov.digest(),
                expected_suite: CipherSuite::Aes256Gcm,
                expected_key_id: "kms-key:uncovered".to_owned(),
                expected_generation: Generation::GENESIS,
                manifest: uncov,
                expected_predecessor: None,
            });
            let mut b2 = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st2 = InMemoryObjectStore::new(ObjectLimits::default());
            let r2 = retrieve_and_verify_incident(&req_bad, &auth, &mut b2, &mut st2);

            let sv = verify_retrieval_receipt(&r1, &st1).is_ok()
                && verify_retrieval_receipt(&r2, &st2).is_ok();
            let passed = r1.state == IncidentRetrievalState::Verified
                && r1.encryption_generation == Some(2)
                && r2.state == IncidentRetrievalState::PartialPreserved
                && r2.error_code.as_deref() == Some(ERR_ENCRYPTION)
                && !r2.root_published
                && sv;
            let mut c = r1.cost;
            add_cost(&mut c, r2.cost);
            add_cost(&mut total_cost, c);
            cases.push(seal_case(
                RestoreMatrixScenario::EncryptionRotationValidAndUncoveredRefusal,
                s,
                passed,
                IncidentRetrievalState::Verified,
                r1.state,
                r2.error_code,
                r1.root_published,
                false,
                sv,
                None,
                r1.receipt_digest,
                c,
                5,
                "FSS-065 gen 1->2 rotation verified; uncovered leaf refused root publication",
                "rotation(gen1->gen2) + uncovered(leaf_b)",
            ));
        }

        // 11. AuthorityPrivacyExpiryBasisAndFenceRefusals
        {
            let s = seed.wrapping_add(11);
            let req = make_request(&corpus, contract_basis_digest, "req:s11-auth", false);
            let mut b = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st = InMemoryObjectStore::new(ObjectLimits::default());

            let mut a1 = auth.clone();
            a1.capability_active = false;
            let r1 = retrieve_and_verify_incident(&req, &a1, &mut b, &mut st);

            let mut a2 = auth.clone();
            a2.privacy_projection = PrivacyRetrievalClass::Denied;
            let r2 = retrieve_and_verify_incident(&req, &a2, &mut b, &mut st);

            let mut a3 = auth.clone();
            a3.now = a3.expires_at;
            let r3 = retrieve_and_verify_incident(&req, &a3, &mut b, &mut st);

            let mut a4 = auth.clone();
            a4.contract_basis_digest = ContentDigest::sha256(b"drifted-contract-basis");
            let r4 = retrieve_and_verify_incident(&req, &a4, &mut b, &mut st);

            let mut a5 = auth.clone();
            a5.active_lease_fence = 99;
            let r5 = retrieve_and_verify_incident(&req, &a5, &mut b, &mut st);

            let mut req_sec = req.clone();
            req_sec.incident_id = "rtsp://root:canarypass@10.0.0.9/ch1".to_owned();
            let r6 = retrieve_and_verify_incident(&req_sec, &auth, &mut b, &mut st);

            let sv = verify_retrieval_receipt(&r1, &st).is_ok()
                && verify_retrieval_receipt(&r2, &st).is_ok()
                && verify_retrieval_receipt(&r3, &st).is_ok()
                && verify_retrieval_receipt(&r4, &st).is_ok()
                && verify_retrieval_receipt(&r5, &st).is_ok()
                && verify_retrieval_receipt(&r6, &st).is_ok()
                && !r6
                    .to_jsonl_line("secret_check", s, "repro")
                    .contains("canarypass");
            let passed = r1.error_code.as_deref() == Some(ERR_AUTHORITY)
                && r2.error_code.as_deref() == Some(ERR_PRIVACY)
                && r3.error_code.as_deref() == Some(ERR_EXPIRED)
                && r4.error_code.as_deref() == Some(ERR_BASIS_DRIFT)
                && r5.error_code.as_deref() == Some(ERR_STALE_GEN)
                && r6.error_code.as_deref() == Some(ERR_SECRET)
                && r1.cost.backend_ops == 0
                && st.object_count() == 0
                && sv;
            cases.push(seal_case(
                RestoreMatrixScenario::AuthorityPrivacyExpiryBasisAndFenceRefusals,
                s,
                passed,
                IncidentRetrievalState::Refused,
                r1.state,
                r1.error_code,
                false,
                false,
                sv,
                None,
                r1.receipt_digest,
                RetrievalCostRow::default(),
                7,
                "revoked cap, privacy denial, expiry, basis drift, stale fence, and secret leak all refused with 0 I/O",
                "6_precondition_refusals",
            ));
        }

        // 12. ResourcePressureBudgetAndDepthBounds
        {
            let s = seed.wrapping_add(12);
            let base_req = make_request(&corpus, contract_basis_digest, "req:s12-pressure", false);

            let mut req_obj = base_req.clone();
            req_obj.budget.max_objects = 3;
            let mut b1 = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st1 = InMemoryObjectStore::new(ObjectLimits::default());
            let r1 = retrieve_and_verify_incident(&req_obj, &auth, &mut b1, &mut st1);

            let mut req_ops = base_req.clone();
            req_ops.budget.max_backend_ops = 2;
            let mut b2 = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st2 = InMemoryObjectStore::new(ObjectLimits::default());
            let r2 = retrieve_and_verify_incident(&req_ops, &auth, &mut b2, &mut st2);

            let mut req_depth = base_req.clone();
            req_depth.budget.max_depth = 1;
            let mut b3 = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st3 = InMemoryObjectStore::new(ObjectLimits::default());
            let r3 = retrieve_and_verify_incident(&req_depth, &auth, &mut b3, &mut st3);

            let sv = verify_retrieval_receipt(&r1, &st1).is_ok()
                && verify_retrieval_receipt(&r2, &st2).is_ok()
                && verify_retrieval_receipt(&r3, &st3).is_ok();
            let passed = r1.error_code.as_deref() == Some(ERR_BUDGET)
                && !r1.root_published
                && r2.error_code.as_deref() == Some(ERR_BUDGET)
                && !r2.root_published
                && r3.error_code.as_deref() == Some(ERR_CYCLE_OR_DEPTH)
                && !r3.root_published
                && sv;
            let mut c = r1.cost;
            add_cost(&mut c, r2.cost);
            add_cost(&mut c, r3.cost);
            add_cost(&mut total_cost, c);
            cases.push(seal_case(
                RestoreMatrixScenario::ResourcePressureBudgetAndDepthBounds,
                s,
                passed,
                IncidentRetrievalState::PartialPreserved,
                r1.state,
                r1.error_code,
                r1.root_published,
                false,
                sv,
                None,
                r1.receipt_digest,
                c,
                6,
                "object, backend-op, and manifest-depth ceilings terminated cleanly with 0 published roots",
                "max_objects=3, max_ops=2, max_depth=1",
            ));
        }

        // 13. PostRestoreTamperAndRootBeforeCompleteDetection
        {
            let s = seed.wrapping_add(13);
            let req = make_request(&corpus, contract_basis_digest, "req:s13-tamper", true);
            let mut b = seed_in_memory(&corpus, PublicationState::Replicated);
            let mut st = InMemoryObjectStore::new(ObjectLimits::default());
            let rep = retrieve_and_verify_incident(&req, &auth, &mut b, &mut st);
            let ok_before = verify_retrieval_receipt(&rep, &st).is_ok();

            let mut forged = rep.clone();
            forged.grants_effect_authority = true;
            forged.receipt_digest = forged.compute_digest();
            let caught_auth =
                verify_retrieval_receipt(&forged, &st).is_err_and(|e| e.code == ERR_TAMPER);

            let mut bad_detail = rep.clone();
            bad_detail.detail.push_str(" forged");
            let caught_digest =
                verify_retrieval_receipt(&bad_detail, &st).is_err_and(|e| e.code == ERR_TAMPER);

            let _ = st.corrupt_for_test(corpus.leaf_a.0);
            let caught_store =
                verify_retrieval_receipt(&rep, &st).is_err_and(|e| e.code == ERR_TAMPER);

            let passed = ok_before && caught_auth && caught_digest && caught_store;
            add_cost(&mut total_cost, rep.cost);
            cases.push(seal_case(
                RestoreMatrixScenario::PostRestoreTamperAndRootBeforeCompleteDetection,
                s,
                passed,
                IncidentRetrievalState::Verified,
                rep.state,
                None,
                rep.root_published,
                rep.closure_digest == Some(oracle_closure_digest),
                passed,
                None,
                rep.receipt_digest,
                rep.cost,
                4,
                "standalone verifier detected unlawful authority elevation, receipt edit, and target custody corruption",
                "post_restore_tamper(auth,digest,store)",
            ));
        }

        // 14. DurabilityFloorAndWitnessFailureNonCollapse
        {
            let s = seed.wrapping_add(14);
            let req = make_request(&corpus, contract_basis_digest, "req:s14-noncollapse", false);

            let mut b_vis = seed_in_memory(&corpus, PublicationState::Replicated);
            b_vis.set_state(corpus.leaf_a.0, PublicationState::Visible);
            let mut st_vis = InMemoryObjectStore::new(ObjectLimits::default());
            let r_vis = retrieve_and_verify_incident(&req, &auth, &mut b_vis, &mut st_vis);

            let mut b_wit = seed_in_memory(&corpus, PublicationState::Replicated);
            b_wit.inject_witness_failure(corpus.shared_leaf.0, "scrub parity mismatch");
            let mut st_wit = InMemoryObjectStore::new(ObjectLimits::default());
            let r_wit = retrieve_and_verify_incident(&req, &auth, &mut b_wit, &mut st_wit);

            let sv = verify_retrieval_receipt(&r_vis, &st_vis).is_ok()
                && verify_retrieval_receipt(&r_wit, &st_wit).is_ok();
            let passed = r_vis.state == IncidentRetrievalState::PartialPreserved
                && r_vis.error_code.as_deref() == Some(ERR_DURABILITY)
                && !r_vis.root_published
                && r_wit.state == IncidentRetrievalState::Indeterminate
                && r_wit.error_code.as_deref() == Some(ERR_WITNESS)
                && !r_wit.root_published
                && sv;
            let mut c = r_vis.cost;
            add_cost(&mut c, r_wit.cost);
            add_cost(&mut total_cost, c);
            cases.push(seal_case(
                RestoreMatrixScenario::DurabilityFloorAndWitnessFailureNonCollapse,
                s,
                passed,
                IncidentRetrievalState::Indeterminate,
                r_wit.state,
                r_wit.error_code,
                r_wit.root_published,
                false,
                sv,
                None,
                r_wit.receipt_digest,
                c,
                6,
                "Visible-only object refused below Durable floor and witness probe failure prevented publication",
                "Visible<Durable + WitnessFailed(shared_leaf)",
            ));
        }

        let total_cases = cases.len();
        let passed_cases = cases.iter().filter(|c| c.passed).count();
        let failed_cases = total_cases - passed_cases;

        let mut proof = RestoreFaultMatrixProof {
            format_version: RESTORE_FAULT_MATRIX_FORMAT_VERSION,
            bead_id: "fss-x4a.13.9".to_owned(),
            ref_id: "FSS-069".to_owned(),
            seed,
            contract_basis_digest,
            chunk_plan_digest: corpus.chunk_plan_digest,
            oracle_closure_digest,
            total_cases,
            passed_cases,
            failed_cases,
            cases,
            total_cost,
            excluded_dimensions: EXCLUDED_DIMENSIONS.iter().map(|s| (*s).to_owned()).collect(),
            claim_limits: "Deterministic in-process and RemoteProviderSimulator restore/fault matrix only; excludes live S3 network I/O, physical RaptorQ coding, and live KMS/HSM unwrap.".to_owned(),
            grants_effect_authority: false,
            certifies_live_network_durability: false,
            proof_digest: ContentDigest::sha256(b"unsealed-matrix-proof"),
        };
        proof.proof_digest = proof.compute_digest();
        Ok(proof)
    }

    /// Independently verifies a sealed [`RestoreFaultMatrixProof`] artifact fail-closed.
    pub fn verify_restore_matrix_proof(
        proof: &RestoreFaultMatrixProof,
    ) -> Result<(), RestoreMatrixProofError> {
        if proof.format_version != RESTORE_FAULT_MATRIX_FORMAT_VERSION {
            return Err(RestoreMatrixProofError {
                code: ERR_TAMPER,
                detail: format!("unexpected format_version {}", proof.format_version),
            });
        }
        if proof.proof_digest != proof.compute_digest() {
            return Err(RestoreMatrixProofError {
                code: ERR_TAMPER,
                detail: "proof_digest mismatch against recomputed canonical digest".to_owned(),
            });
        }
        if proof.grants_effect_authority || proof.certifies_live_network_durability {
            return Err(RestoreMatrixProofError {
                code: ERR_TAMPER,
                detail: "proof unlawfully asserts effect authority or live-network durability"
                    .to_owned(),
            });
        }
        for required_excl in EXCLUDED_DIMENSIONS {
            if !proof.excluded_dimensions.iter().any(|d| d == required_excl) {
                return Err(RestoreMatrixProofError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "required excluded dimension '{required_excl}' omitted from proof"
                    ),
                });
            }
        }
        if proof.total_cases != RestoreMatrixScenario::ALL.len()
            || proof.cases.len() != proof.total_cases
            || proof.passed_cases != proof.total_cases
            || proof.failed_cases != 0
        {
            return Err(RestoreMatrixProofError {
                code: ERR_TAMPER,
                detail: format!(
                    "incomplete or failing matrix proof: {}/{} passed (failed={})",
                    proof.passed_cases, proof.total_cases, proof.failed_cases
                ),
            });
        }
        if proof.claim_limits.trim().is_empty() {
            return Err(RestoreMatrixProofError {
                code: ERR_TAMPER,
                detail: "proof claim_limits must be non-empty".to_owned(),
            });
        }
        if contains_secret_or_credential_pattern(&proof.claim_limits) {
            return Err(RestoreMatrixProofError {
                code: ERR_SECRET,
                detail: "proof claim_limits contains secret/credential pattern".to_owned(),
            });
        }
        let mut seen_scenarios = BTreeSet::new();
        for (idx, case) in proof.cases.iter().enumerate() {
            if !seen_scenarios.insert(case.scenario.as_str()) {
                return Err(RestoreMatrixProofError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "duplicate scenario '{}' in matrix proof",
                        case.scenario.as_str()
                    ),
                });
            }
            if case.reproducer.scenario != case.scenario.as_str() {
                return Err(RestoreMatrixProofError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "case[{idx}] reproducer scenario '{}' disagrees with '{}'",
                        case.reproducer.scenario,
                        case.scenario.as_str()
                    ),
                });
            }
            if case.case_digest != case.compute_digest() {
                return Err(RestoreMatrixProofError {
                    code: ERR_TAMPER,
                    detail: format!("case[{idx}] ({}) digest mismatch", case.scenario.as_str()),
                });
            }
            if !case.passed || !case.standalone_verified {
                return Err(RestoreMatrixProofError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "case[{idx}] ({}) did not pass cleanly",
                        case.scenario.as_str()
                    ),
                });
            }
            if contains_secret_or_credential_pattern(&case.detail)
                || contains_secret_or_credential_pattern(&case.reproducer.fault_summary)
                || contains_secret_or_credential_pattern(&case.reproducer.repro_command)
            {
                return Err(RestoreMatrixProofError {
                    code: ERR_SECRET,
                    detail: format!(
                        "case[{idx}] ({}) contains forbidden secret/credential pattern",
                        case.scenario.as_str()
                    ),
                });
            }
        }
        for required in RestoreMatrixScenario::ALL {
            if !seen_scenarios.contains(required.as_str()) {
                return Err(RestoreMatrixProofError {
                    code: ERR_TAMPER,
                    detail: format!(
                        "required matrix scenario '{}' absent from proof",
                        required.as_str()
                    ),
                });
            }
        }
        Ok(())
    }
}
