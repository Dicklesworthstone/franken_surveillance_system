#![forbid(unsafe_code)]
//! Explicit evidence holds and minimum-retention deadlines (FSS-037 / GOAL-009).
//!
//! A hold is a local retention decision, not a legal conclusion or an erasure promise.
//! Placement and release require the existing retention prepare/commit capabilities and an
//! exact principal- and anchor-bound approval. One identifier has exactly two possible
//! generations: held, then released. Released identifiers are never reused, and time alone
//! never releases a hold. Records are retained authority history, not deletable derivatives.
//! Deadline holds use v2 records and require an approved `Expired` successor with an
//! owner-attested current-time interval whose earliest bound reached the original deadline.
//! Clock assertions are explicit, never inferred from media or confused with calibration.
//! Indefinite v1 records and approvals keep their exact bytes.
//!
//! The deployment lock serializes holds with deletion. No new hold mutation is admitted while
//! a deletion record lacks completion: preservation cannot be promised after removal started.
//! Deletion checks the *current* closure of each held import, including shared derivatives,
//! rather than freezing only the objects that happened to exist when the hold was placed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::region::ContextAuthority;
use fss_core::{
    BatchId, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval,
    ContentDigest, ContractError, DigestAlgorithm, EvidenceDelta, EvidenceDeltaBatch, LedgerAnchor,
    LedgerSnapshot, ObjectId, Plane, PrincipalId, TimestampNs,
};

use super::inspection::Preparation;
use super::walk::Universe;
use super::{DeletionError, DeletionPlan, Finding};
use crate::ingest::{FileIngestError, RetainedFileImport, RetainedReadLimits};
use crate::migration::VerifiedMigrationBasis;
use crate::reference_deployment::FAMILY_EVIDENCE_HOLD;
use crate::retained_source::{ImmutableRetainedSource, RetainedSource};
use crate::{ReferenceDeployment, ReferenceError, ReplayCx};

/// Existing registered capability for inspection and preparation of retention changes.
pub const CAP_HOLD_PREPARE: &str = "CAP-RETENTION-PREPARE-001";
/// Existing registered capability for exact approval of retention changes, including release.
pub const CAP_HOLD_COMMIT: &str = "CAP-RETENTION-COMMIT-001";
/// Canonical record domain; its bytes are the payload of an `evidence_hold` ledger delta.
pub const HOLD_DOMAIN: &str = "fss.evidence_hold.v1";
/// Deadline placement/expiry domain. Older hold readers refuse v2 rather than assume release.
pub const HOLD_DEADLINE_DOMAIN: &str = "fss.evidence_hold.v2";
/// Approval binds the complete record, principal, scope, transition, and authority anchor.
pub const HOLD_APPROVAL_DOMAIN: &str = "fss.evidence_hold_approval.v1";
/// Reserved object namespace; generic ledger writes must not shadow a hold under another family.
pub const HOLD_OBJECT_PREFIX: &str = "object:evidence-hold:";
/// Bound on lifetime identifiers, including released tombstones. Never evict audit history.
pub const MAX_HOLDS: usize = 256;
/// Bound on simultaneous held import closures evaluated during deletion.
pub const MAX_ACTIVE_HOLDS: usize = 32;
/// Hard record size ceiling, checked before canonical decoding.
pub const MAX_HOLD_RECORD_BYTES: usize = 8_192;
/// Cooperative read/prepare checkpoint.
pub const STAGE_HOLD_READ: &str = "evidence_hold:read";
/// Last checkpoint before any payload is staged.
pub const STAGE_HOLD_REVALIDATED: &str = "evidence_hold:revalidated";
/// A staged record is not yet an effective hold or release.
pub const STAGE_HOLD_STAGED: &str = "evidence_hold:staged";
/// Post-commit checkpoint, never converted into a failed operation.
pub const STAGE_HOLD_COMMITTED: &str = "evidence_hold:committed";

mod state;
pub use state::{HoldState, RetentionReadiness};

/// Complete operator request. The principal is taken from explicit context authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HoldRequest {
    /// Site-local, never-reused identifier: 1..64 ASCII letters, digits, underscores or hyphens.
    pub hold_id: String,
    /// Exact completed import identity, not a filename or sensor alias.
    pub import_identity: ContentDigest,
    /// Desired lifecycle transition.
    pub state: HoldState,
    /// Nonempty bounded operator rationale; must not contain secrets or media content.
    pub reason: String,
}

impl HoldRequest {
    /// Checks bounds before reading custody or allocating history state.
    pub fn validate(&self) -> Result<(), HoldError> {
        if self.hold_id.is_empty()
            || self.hold_id.len() > 64
            || !self
                .hold_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(HoldError::InvalidRequest(
                "hold id must be 1..64 of [A-Za-z0-9_-]",
            ));
        }
        if self.import_identity.algorithm() != DigestAlgorithm::Sha256 {
            return Err(HoldError::InvalidRequest("import identity must be SHA-256"));
        }
        if self.reason.trim().is_empty()
            || self.reason.len() > 512
            || self.reason.chars().any(char::is_control)
        {
            return Err(HoldError::InvalidRequest(
                "reason must be 1..512 bytes without controls",
            ));
        }
        self.state.validate()?;
        Ok(())
    }
}

/// Validated, immutable retained record. Construction is owned by preparation and decoding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HoldRecord {
    request: HoldRequest,
    principal: String,
    site: String,
    basis: LedgerAnchor,
    predecessor: Option<ContentDigest>,
}

impl HoldRecord {
    /// Exact request, including scope, lifecycle state, and rationale.
    #[must_use]
    pub fn request(&self) -> &HoldRequest {
        &self.request
    }
    /// Audit principal whose approval was required. Not remote authentication.
    #[must_use]
    pub fn principal(&self) -> &str {
        &self.principal
    }
    /// Site lineage in which the record is authoritative.
    #[must_use]
    pub fn site(&self) -> &str {
        &self.site
    }
    /// Exact authority position against which the transition was prepared.
    #[must_use]
    pub fn basis(&self) -> &LedgerAnchor {
        &self.basis
    }
    /// Held record this release succeeds, or no predecessor for initial placement.
    #[must_use]
    pub fn predecessor(&self) -> Option<ContentDigest> {
        self.predecessor
    }

    /// Canonical payload. Holds have commit-sequence semantics, not inferred capture times.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = CanonicalEncoder::new();
        e.bytes(b"FSSHLD01");
        e.u32(self.request.state.wire_version());
        e.text(self.request.state.record_domain());
        e.text(&self.request.hold_id);
        e.digest(self.request.import_identity);
        self.request.state.encode(&mut e);
        e.text(&self.request.reason);
        e.text(&self.principal);
        e.text(&self.site);
        self.basis.encode_canonical(&mut e);
        match self.predecessor {
            None => e.u8(0),
            Some(digest) => {
                e.u8(1);
                e.digest(digest);
            }
        }
        e.finish()
    }

    /// Exact record identity.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        ContentDigest::sha256(&self.to_bytes())
    }

    /// Exact approval of the record; no write is implied by possessing this digest.
    #[must_use]
    pub fn approval(&self) -> ContentDigest {
        let mut e = CanonicalEncoder::new();
        e.text(HOLD_APPROVAL_DOMAIN);
        e.digest(self.digest());
        ContentDigest::sha256(&e.finish())
    }

    /// Decode against the retained payload digest, refusing noncanonical or oversized records.
    pub fn from_bytes(bytes: &[u8], expected: ContentDigest) -> Result<Self, HoldError> {
        if bytes.len() > MAX_HOLD_RECORD_BYTES || ContentDigest::sha256(bytes) != expected {
            return Err(HoldError::InvalidRecord);
        }
        let mut d = CanonicalDecoder::new(bytes);
        if d.bytes()? != b"FSSHLD01" {
            return Err(HoldError::InvalidRecord);
        }
        let version = d.u32()?;
        let domain = match version {
            1 => HOLD_DOMAIN,
            2 => HOLD_DEADLINE_DOMAIN,
            _ => return Err(HoldError::InvalidRecord),
        };
        if d.text()? != domain {
            return Err(HoldError::InvalidRecord);
        }
        let hold_id = d.text()?.to_owned();
        let import_identity = d.digest()?;
        let state = HoldState::decode(version, &mut d)?;
        let reason = d.text()?.to_owned();
        let principal = d.text()?.to_owned();
        let site = d.text()?.to_owned();
        let basis = LedgerAnchor::decode_canonical(&mut d)?;
        let predecessor = match d.u8()? {
            0 => None,
            1 => Some(d.digest()?),
            _ => return Err(HoldError::InvalidRecord),
        };
        d.ensure_finished()?;
        let record = Self {
            request: HoldRequest {
                hold_id,
                import_identity,
                state,
                reason,
            },
            principal,
            site,
            basis,
            predecessor,
        };
        record
            .request
            .validate()
            .map_err(|_| HoldError::InvalidRecord)?;
        PrincipalId::parse(&record.principal).map_err(|_| HoldError::InvalidRecord)?;
        crate::reference_deployment::validate_site_lineage(&record.site)
            .map_err(|_| HoldError::InvalidRecord)?;
        if record.site.len() > 256
            || record.principal.len() > 256
            || state.is_active() != predecessor.is_none()
            || predecessor.is_some_and(|p| p.algorithm() != DigestAlgorithm::Sha256)
            || record.to_bytes() != bytes
        {
            return Err(HoldError::InvalidRecord);
        }
        Ok(record)
    }

    fn object_id(&self) -> Result<ObjectId, HoldError> {
        let mut e = CanonicalEncoder::new();
        e.text(HOLD_DOMAIN);
        e.text(&self.site);
        e.text(&self.request.hold_id);
        Ok(ObjectId::parse(format!(
            "{HOLD_OBJECT_PREFIX}{}",
            hex(ContentDigest::sha256(&e.finish()))
        ))?)
    }

    fn batch_id(&self) -> Result<BatchId, HoldError> {
        Ok(BatchId::parse(format!(
            "batch:evidence-hold:{}",
            hex(self.digest())
        ))?)
    }

    fn children(&self) -> Vec<ContentDigest> {
        let mut children = vec![self.digest()];
        children.extend(self.predecessor);
        children.sort_unstable();
        children.dedup();
        children
    }

    fn delta(&self) -> Result<EvidenceDelta, HoldError> {
        Ok(EvidenceDelta {
            delta_id: format!("delta:evidence-hold:{}", hex(self.digest())),
            family: FAMILY_EVIDENCE_HOLD.to_owned(),
            object_id: self.object_id()?,
            prior_generation: self.predecessor.map(|_| 1),
            new_generation: self.request.state.generation(),
            // As with privacy declarations, this is administrative metadata, not sensor time.
            validity: CaptureInterval::new(TimestampNs(0), TimestampNs(0))?,
            plane: Plane::Authority,
            payload_digest: self.digest(),
            witness_digest: self.predecessor,
            operation_id: None,
        })
    }
}

/// Why no retention change or trustworthy hold read was produced.
#[derive(Debug)]
pub enum HoldError {
    /// Invalid bounded request.
    InvalidRequest(&'static str),
    /// Retention capability, principal, site, or cancellation authority does not match.
    Unauthorized,
    /// No placement exists for the requested release.
    UnknownHold,
    /// Identifier already belongs to another import or a different placement request.
    Conflict,
    /// A released identifier cannot be reactivated.
    ReleasedIdentifier,
    /// Approval no longer names the exact prepared transition.
    StaleApproval,
    /// The earliest owner-attested time has not reached the minimum-retention deadline.
    RetentionNotElapsed,
    /// A deletion is already committed but not complete; preservation can no longer be promised.
    DeletionInProgress,
    /// Bounds on retained history or active closures were exhausted; never evict holds.
    Limit,
    /// Missing, corrupt, shadowed, or inconsistent retained authority. Never treated as no hold.
    InvalidRecord,
    /// Cooperative cancellation, including a pre-append staged record.
    Cancelled,
    /// Underlying canonical refusal.
    Contract(ContractError),
    /// Underlying authority/custody refusal.
    Reference(Box<ReferenceError>),
    /// Spool read failed.
    Spool(fss_object::SpoolError),
    /// The named retained import cannot be opened.
    Import(Box<FileIngestError>),
    /// Deletion history cannot be verified, or evidence has already been deleted.
    Deletion(Box<DeletionError>),
}

impl HoldError {
    /// Stable refusal identity declared in the hold contract registry.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::Unauthorized => "ERR-AUTH-DENIED-001",
            Self::StaleApproval => "ERR-HOLD-APPROVAL-STALE-001",
            Self::RetentionNotElapsed => "ERR-RETENTION-NOT-ELAPSED-001",
            Self::DeletionInProgress => "ERR-HOLD-DELETION-IN-PROGRESS-001",
            Self::InvalidRequest(_)
            | Self::UnknownHold
            | Self::Conflict
            | Self::ReleasedIdentifier => "ERR-HOLD-REQUEST-001",
            Self::Limit => "ERR-HOLD-BOUND-001",
            Self::Cancelled => "ERR-HOLD-CANCELLED-001",
            _ => "ERR-HOLD-STORAGE-001",
        }
    }
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(why) => write!(f, "invalid evidence hold: {why}"),
            Self::Unauthorized => f.write_str("retention authority denied or mismatched"),
            Self::UnknownHold => f.write_str("no placement exists for this hold identifier"),
            Self::Conflict => {
                f.write_str("hold identifier already names a different request or import")
            }
            Self::ReleasedIdentifier => {
                f.write_str("released hold identifiers are never reused; choose a new identifier")
            }
            Self::StaleApproval => f.write_str(
                "hold approval is stale or mismatched; preview the exact transition again",
            ),
            Self::RetentionNotElapsed => f.write_str(
                "minimum retention has not certainly elapsed under the owner-attested time bounds",
            ),
            Self::DeletionInProgress => {
                f.write_str("a deletion has started but is incomplete; hold mutation refused")
            }
            Self::Limit => f.write_str("evidence hold history or active-closure bound exhausted"),
            Self::InvalidRecord => {
                f.write_str("evidence hold authority or custody is inconsistent")
            }
            Self::Cancelled => f.write_str("evidence hold operation cancelled before commit"),
            Self::Contract(e) => write!(f, "hold contract: {e}"),
            Self::Reference(e) => write!(f, "hold authority: {e}"),
            Self::Spool(e) => write!(f, "hold custody: {e}"),
            Self::Import(e) => write!(f, "hold import: {e}"),
            Self::Deletion(e) => write!(f, "hold deletion history: {e}"),
        }
    }
}
impl std::error::Error for HoldError {}
impl From<ContractError> for HoldError {
    fn from(e: ContractError) -> Self {
        Self::Contract(e)
    }
}
impl From<ReferenceError> for HoldError {
    fn from(e: ReferenceError) -> Self {
        Self::Reference(Box::new(e))
    }
}
impl From<fss_object::SpoolError> for HoldError {
    fn from(e: fss_object::SpoolError) -> Self {
        Self::Spool(e)
    }
}
impl From<FileIngestError> for HoldError {
    fn from(e: FileIngestError) -> Self {
        Self::Import(Box::new(e))
    }
}
impl From<DeletionError> for HoldError {
    fn from(e: DeletionError) -> Self {
        Self::Deletion(Box::new(e))
    }
}

fn hex(digest: ContentDigest) -> String {
    digest.bytes().iter().map(|b| format!("{b:02x}")).collect()
}
fn checkpoint(cx: &ReplayCx, stage: &'static str) -> Result<(), HoldError> {
    cx.checkpoint(stage).map_err(|_| HoldError::Cancelled)
}
fn authorize(
    deployment: &ReferenceDeployment,
    authority: &ContextAuthority,
    cx: &ReplayCx,
    cap: &str,
) -> Result<(), HoldError> {
    authority.validate()?;
    checkpoint(cx, STAGE_HOLD_READ)?;
    if cx.root_dir() != deployment.root()
        || !authority.has_capability(cap)
        || authority.cancellation_reason.is_some()
        || authority.anchor_universe != ContentDigest::sha256(deployment.site_lineage().as_bytes())
        || authority.principal.len() > 256
        || deployment.site_lineage().len() > 256
    {
        return Err(HoldError::Unauthorized);
    }
    Ok(())
}

/// Preparation/commit result. `Proposed` changes no retention authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoldOutcome {
    /// Nothing was written; exact approval is required.
    Proposed,
    /// This call appended the authoritative transition.
    Committed,
    /// Exact current request and approval were already committed; no write.
    AlreadyCurrent,
}
impl HoldOutcome {
    /// Stable machine spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Proposed => "proposed",
            Self::Committed => "committed",
            Self::AlreadyCurrent => "already_current",
        }
    }
}

/// Exact prepared or committed retention transition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HoldReceipt {
    /// Immutable record whose approval is required or was consumed.
    pub record: HoldRecord,
    /// Whether authority changed.
    pub outcome: HoldOutcome,
}

#[derive(Default)]
pub(super) struct HoldIndex {
    current: BTreeMap<String, HoldRecord>,
}

/// Validate exact retained hold authority through a caller-owned, read-only custody reader.
/// The caller supplies one verified journal snapshot and its complete committed batches;
/// no deployment is opened, no hold is released, and no missing record is treated as release.
pub(crate) fn verify_retained_hold_history<'a>(
    snapshot: &LedgerSnapshot,
    batches: impl IntoIterator<Item = &'a EvidenceDeltaBatch>,
    migration: Option<&VerifiedMigrationBasis>,
    cx: &ReplayCx,
    read: impl FnMut(ContentDigest) -> Result<Vec<u8>, HoldError>,
) -> Result<BTreeSet<String>, HoldError> {
    // The V2 reader also checks that the separate daemon writer has never
    // taken over one of these identities, including a released one.
    HoldIndex::from_history(snapshot, batches, migration, cx, read)
        .map(|index| index.current.into_keys().collect())
}

/// Rebuild exact hold transitions through an immutable, bounded native custody owner.
/// The inspection owner admits authority and revalidates every payload and the final head.
pub(crate) fn retained_hold_records(
    source: &ImmutableRetainedSource<'_>,
    cx: &ReplayCx,
) -> Result<Vec<HoldRecord>, HoldError> {
    Ok(retained_index(source, cx)?.current.into_values().collect())
}

pub(super) fn retained_index(
    source: &ImmutableRetainedSource<'_>,
    cx: &ReplayCx,
) -> Result<HoldIndex, HoldError> {
    let ledger = source.ledger();
    HoldIndex::from_history(
        ledger.current(),
        ledger.batches(),
        source.migration_basis(),
        cx,
        |digest| {
            source
                .read_object_bounded(digest, MAX_HOLD_RECORD_BYTES)
                .map_err(HoldError::from)
        },
    )
}

impl HoldIndex {
    /// Rebuild solely from validated authoritative batches; never infer missing custody as release.
    pub(super) fn read(deployment: &ReferenceDeployment, cx: &ReplayCx) -> Result<Self, HoldError> {
        Self::from_history(
            deployment.ledger().current(),
            deployment.ledger().batches(),
            None,
            cx,
            |digest| {
                deployment
                    .publisher()
                    .spool()
                    .read_bounded(digest, MAX_HOLD_RECORD_BYTES)
                    .map_err(HoldError::from)
            },
        )
    }

    fn from_history<'a>(
        snapshot: &LedgerSnapshot,
        batches: impl IntoIterator<Item = &'a EvidenceDeltaBatch>,
        migration: Option<&VerifiedMigrationBasis>,
        cx: &ReplayCx,
        mut read: impl FnMut(ContentDigest) -> Result<Vec<u8>, HoldError>,
    ) -> Result<Self, HoldError> {
        checkpoint(cx, STAGE_HOLD_READ)?;
        let mut index = Self::default();
        let mut records = 0;
        for batch in batches {
            checkpoint(cx, STAGE_HOLD_READ)?;
            for delta in &batch.deltas {
                if delta.family != FAMILY_EVIDENCE_HOLD
                    && !delta.object_id.as_str().starts_with(HOLD_OBJECT_PREFIX)
                {
                    continue;
                }
                records += 1;
                if records > MAX_HOLDS * 2 {
                    return Err(HoldError::Limit);
                }
                let bytes = read(delta.payload_digest)?;
                let record = HoldRecord::from_bytes(&bytes, delta.payload_digest)?;
                if record.site != snapshot.anchor.site_lineage
                    || !VerifiedMigrationBasis::matches_retention_basis(
                        migration,
                        batch,
                        &record.basis,
                    )
                    || batch.deltas.len() != 1
                    || *delta != record.delta()?
                    || batch.batch_id != record.batch_id()?
                    || batch.children != record.children()
                {
                    return Err(HoldError::InvalidRecord);
                }
                let prior = index.current.get(&record.request.hold_id);
                match (prior, record.request.state) {
                    (None, state) if state.is_active() => {
                        if index.current.len() == MAX_HOLDS {
                            return Err(HoldError::Limit);
                        }
                    }
                    (Some(prior), next)
                        if prior.request.state.permits_successor(next)
                            && prior.request.import_identity == record.request.import_identity
                            && record.predecessor == Some(prior.digest()) => {}
                    _ => return Err(HoldError::InvalidRecord),
                }
                index.current.insert(record.request.hold_id.clone(), record);
                if index.active_count() > MAX_ACTIVE_HOLDS {
                    return Err(HoldError::Limit);
                }
            }
        }
        for record in index.current.values() {
            let object = record.object_id()?;
            let current = snapshot
                .objects
                .get(&object)
                .ok_or(HoldError::InvalidRecord)?;
            if current.family != FAMILY_EVIDENCE_HOLD
                || current.plane != Plane::Authority
                || current.generation != record.request.state.generation()
                || current.payload_digest != record.digest()
            {
                return Err(HoldError::InvalidRecord);
            }
        }
        Ok(index)
    }

    fn active_count(&self) -> usize {
        self.current
            .values()
            .filter(|r| r.request.state.is_active())
            .count()
    }

    /// Scan each distinct held import's closure once, for reuse across candidate cohorts.
    pub(super) fn protection(
        &self,
        universe: &Universe,
        deployment: &ReferenceDeployment,
        cx: &ReplayCx,
    ) -> Result<HoldProtection, DeletionError> {
        self.protection_at(universe, Preparation::Writer(deployment), cx)
    }

    pub(super) fn protection_at(
        &self,
        universe: &Universe,
        owner: Preparation<'_, '_>,
        cx: &ReplayCx,
    ) -> Result<HoldProtection, DeletionError> {
        let mut closures: BTreeMap<ContentDigest, ProtectedClosure> = BTreeMap::new();
        for hold in self
            .current
            .values()
            .filter(|r| r.request.state.is_active())
        {
            checkpoint(cx, STAGE_HOLD_READ)?;
            let held_import = hold.request.import_identity;
            if let std::collections::btree_map::Entry::Vacant(entry) = closures.entry(held_import) {
                let held = universe.plan_at(owner, &super::DeletionScope::Import(held_import))?;
                entry.insert(ProtectedClosure {
                    objects: held
                        .deletable
                        .iter()
                        .map(|o| o.digest)
                        .chain(held.retained.iter().map(|o| o.digest))
                        .collect(),
                    slots: held.retractions.into_iter().map(|r| r.slot).collect(),
                    ledger_objects: held.tombstones.into_iter().map(|t| t.object_id).collect(),
                    findings: Vec::new(),
                });
            }
            closures.get_mut(&held_import).ok_or(HoldError::InvalidRecord)?.findings.push(Finding {
                kind: "evidence_hold".to_owned(),
                subject: hold.request.hold_id.clone(),
                detail: format!("held import {held_import}; record {}; explicit release required before deleting overlapping evidence", hold.digest()),
            });
        }
        Ok(HoldProtection { closures })
    }

    /// Add blockers for every held closure touched by the requested deletion. No hold means
    /// byte-identical legacy plans. A shared derivative can block deletion of another import.
    pub(super) fn protect(
        &self,
        universe: &Universe,
        deployment: &ReferenceDeployment,
        plan: DeletionPlan,
        cx: &ReplayCx,
    ) -> Result<DeletionPlan, DeletionError> {
        self.protection(universe, deployment, cx)?.protect(plan, cx)
    }
}

/// A snapshot-bound hold projection. It cannot grant deletion authority or release a hold.
pub(super) struct HoldProtection {
    closures: BTreeMap<ContentDigest, ProtectedClosure>,
}

struct ProtectedClosure {
    objects: BTreeSet<ContentDigest>,
    slots: BTreeSet<String>,
    ledger_objects: BTreeSet<String>,
    findings: Vec<Finding>,
}

impl HoldProtection {
    /// Distinct held import closures evaluated while constructing this projection.
    pub(super) fn len(&self) -> usize {
        self.closures.len()
    }

    /// Apply the same closure-overlap rule to an individual import or a complete union.
    pub(super) fn protect(
        &self,
        mut plan: DeletionPlan,
        cx: &ReplayCx,
    ) -> Result<DeletionPlan, DeletionError> {
        let removed: BTreeSet<_> = plan.deletable.iter().map(|o| o.digest).collect();
        let retracted: BTreeSet<_> = plan.retractions.iter().map(|r| r.slot.as_str()).collect();
        let tombstoned: BTreeSet<_> = plan
            .tombstones
            .iter()
            .map(|t| t.object_id.as_str())
            .collect();
        for (held_import, held) in &self.closures {
            checkpoint(cx, STAGE_HOLD_READ)?;
            let overlap = plan.imports.contains(held_import)
                || held.objects.iter().any(|digest| removed.contains(digest))
                || held
                    .slots
                    .iter()
                    .any(|slot| retracted.contains(slot.as_str()))
                || held
                    .ledger_objects
                    .iter()
                    .any(|object| tombstoned.contains(object.as_str()));
            if overlap {
                plan.blockers.extend(held.findings.iter().cloned());
            }
        }
        plan.blockers.sort();
        plan.blockers.dedup();
        Ok(plan)
    }
}

/// Lists current records, including terminal releases, in identifier order. Writes nothing.
pub fn list_holds(
    deployment: &ReferenceDeployment,
    authority: &ContextAuthority,
    cx: &ReplayCx,
) -> Result<Vec<HoldRecord>, HoldError> {
    authorize(deployment, authority, cx, CAP_HOLD_PREPARE)?;
    Ok(HoldIndex::read(deployment, cx)?
        .current
        .into_values()
        .collect())
}

/// Prepare one placement or release at the exact authority head. Never writes custody or history.
pub fn preview_hold(
    deployment: &ReferenceDeployment,
    request: &HoldRequest,
    authority: &ContextAuthority,
    cx: &ReplayCx,
) -> Result<HoldReceipt, HoldError> {
    authorize(deployment, authority, cx, CAP_HOLD_PREPARE)?;
    prepare_hold(Preparation::Writer(deployment), request, authority, cx)
}

pub(super) fn prepare_hold(
    owner: Preparation<'_, '_>,
    request: &HoldRequest,
    authority: &ContextAuthority,
    cx: &ReplayCx,
) -> Result<HoldReceipt, HoldError> {
    request.validate()?;
    checkpoint(cx, STAGE_HOLD_READ)?;
    let deployment = owner.source();
    let index = match owner {
        Preparation::Writer(writer) => HoldIndex::read(writer, cx)?,
        Preparation::Retained(source) => retained_index(source, cx)?,
    };
    let prior = index.current.get(&request.hold_id);
    if let Some(record) = prior {
        if record.request.import_identity != request.import_identity {
            return Err(HoldError::Conflict);
        }
        if record.request == *request && record.principal == authority.principal {
            return Ok(HoldReceipt {
                record: record.clone(),
                outcome: HoldOutcome::AlreadyCurrent,
            });
        }
    }
    let predecessor = match prior {
        None if !request.state.is_active() => return Err(HoldError::UnknownHold),
        Some(record) if !record.request.state.is_active() => {
            return Err(HoldError::ReleasedIdentifier);
        }
        Some(record) if record.request.state.permits_successor(request.state) => {
            Some(record.digest())
        }
        Some(_) => return Err(HoldError::Conflict),
        None => {
            if index.current.len() == MAX_HOLDS || index.active_count() == MAX_ACTIVE_HOLDS {
                return Err(HoldError::Limit);
            }
            None
        }
    };
    let deletions = owner.deletions()?;
    if deletions.entries().iter().any(|entry| !entry.is_complete()) {
        return Err(HoldError::DeletionInProgress);
    }
    if let Some(entry) = deletions.import(request.import_identity) {
        return Err(DeletionError::EvidenceDeleted {
            import: request.import_identity,
            plan: entry.plan_digest,
        }
        .into());
    }
    let rtp = super::rtp::has_terminal(deployment, request.import_identity);
    let onvif = super::onvif::has_terminal(deployment, request.import_identity);
    if rtp || onvif {
        // A lifecycle identity cannot ambiguously name two import families. Each specialized
        // owner still verifies its own exact bytes and current custody before admission.
        let hex: String = request
            .import_identity
            .bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let file_batch = format!("batch:file-import:{hex}:manifest");
        if (rtp && onvif)
            || deployment
                .ledger()
                .batches()
                .iter()
                .any(|batch| batch.batch_id.as_str() == file_batch)
        {
            return Err(HoldError::InvalidRecord);
        }
        if rtp {
            super::rtp::inspect(owner, request.import_identity, cx)?;
        } else {
            super::onvif::inspect(owner, request.import_identity, cx)?;
        }
    } else {
        RetainedFileImport::open(
            deployment,
            request.import_identity,
            RetainedReadLimits::default(),
            cx,
        )?;
    }
    let record = HoldRecord {
        request: request.clone(),
        principal: authority.principal.clone(),
        site: deployment.site_lineage().to_owned(),
        basis: deployment.current_anchor().clone(),
        predecessor,
    };
    if record.to_bytes().len() > MAX_HOLD_RECORD_BYTES {
        return Err(HoldError::Limit);
    }
    Ok(HoldReceipt {
        record,
        outcome: HoldOutcome::Proposed,
    })
}

/// Commit an exact, freshly revalidated retention transition. A retry of the last identical
/// request requires its original approval and never appends again. Release does not delete bytes.
pub fn commit_hold(
    deployment: &mut ReferenceDeployment,
    request: &HoldRequest,
    approval: ContentDigest,
    authority: &ContextAuthority,
    cx: &ReplayCx,
) -> Result<HoldReceipt, HoldError> {
    authorize(deployment, authority, cx, CAP_HOLD_COMMIT)?;
    authorize(deployment, authority, cx, CAP_HOLD_PREPARE)?;
    commit_checked_hold(deployment, request, approval, authority, cx)
}

// A commit can rederive its exact quote internally, but cannot return
// an unapproved preview. Keep the public direct API's dual capability check.
pub(super) fn commit_checked_hold(
    deployment: &mut ReferenceDeployment,
    request: &HoldRequest,
    approval: ContentDigest,
    authority: &ContextAuthority,
    cx: &ReplayCx,
) -> Result<HoldReceipt, HoldError> {
    let mut receipt = prepare_hold(Preparation::Writer(deployment), request, authority, cx)?;
    if approval != receipt.record.approval() {
        return Err(HoldError::StaleApproval);
    }
    if receipt.outcome == HoldOutcome::AlreadyCurrent {
        return Ok(receipt);
    }
    checkpoint(cx, STAGE_HOLD_REVALIDATED)?;
    let record = &receipt.record;
    let digest = deployment.stage_payload(&record.to_bytes())?;
    if digest != record.digest() {
        return Err(HoldError::InvalidRecord);
    }
    checkpoint(cx, STAGE_HOLD_STAGED)?;
    deployment.append_evidence_hold_batch(
        record.batch_id()?,
        vec![record.delta()?],
        record.children(),
        cx,
    )?;
    receipt.outcome = HoldOutcome::Committed;
    cx.checkpoint_post_commit(STAGE_HOLD_COMMITTED);
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> HoldRecord {
        HoldRecord {
            request: HoldRequest {
                hold_id: "incident-7".into(),
                import_identity: ContentDigest::sha256(b"import"),
                state: HoldState::Held,
                reason: "Preserve incident evidence".into(),
            },
            principal: "principal:owner".into(),
            site: "site:hold".into(),
            basis: LedgerAnchor::genesis("site:hold"),
            predecessor: None,
        }
    }

    #[test]
    fn canonical_hold_roundtrip_and_mutation_rejection() -> Result<(), HoldError> {
        let r = record();
        let bytes = r.to_bytes();
        assert_eq!(HoldRecord::from_bytes(&bytes, r.digest())?, r);
        for offset in 0..bytes.len() {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(HoldRecord::from_bytes(&changed, r.digest()).is_err());
        }
        let mut suffix = bytes.clone();
        suffix.push(0);
        assert!(HoldRecord::from_bytes(&suffix, ContentDigest::sha256(&suffix)).is_err());
        for length in 0..bytes.len() {
            assert!(
                HoldRecord::from_bytes(&bytes[..length], ContentDigest::sha256(&bytes[..length]))
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn approval_binds_scope_reason_actor_anchor_and_transition() {
        let original = record();
        let mut variants = Vec::new();
        let mut r = original.clone();
        r.request.hold_id.push('x');
        variants.push(r);
        let mut r = original.clone();
        r.request.import_identity = ContentDigest::sha256(b"other");
        variants.push(r);
        let mut r = original.clone();
        r.request.reason.push('!');
        variants.push(r);
        let mut r = original.clone();
        r.principal.push('x');
        variants.push(r);
        let mut r = original.clone();
        r.basis.commit_sequence += 1;
        variants.push(r);
        let mut r = original.clone();
        r.request.state = HoldState::Released;
        r.predecessor = Some(original.digest());
        variants.push(r);
        assert!(variants.iter().all(|r| r.approval() != original.approval()));
    }

    #[test]
    fn lifecycle_shape_and_request_bounds_fail_closed() {
        let original = record();
        for id in ["", "has space", "a:b", "../../hold", "unicodé"] {
            let mut request = original.request.clone();
            request.hold_id = id.into();
            assert!(request.validate().is_err());
        }
        for reason in [
            "".to_owned(),
            "  ".to_owned(),
            "line\nbreak".to_owned(),
            "x".repeat(513),
        ] {
            let mut request = original.request.clone();
            request.reason = reason;
            assert!(request.validate().is_err());
        }
        let mut released = original.clone();
        released.request.state = HoldState::Released;
        let bytes = released.to_bytes();
        assert!(HoldRecord::from_bytes(&bytes, ContentDigest::sha256(&bytes)).is_err());
        let mut first = original.clone();
        first.predecessor = Some(original.digest());
        let bytes = first.to_bytes();
        assert!(HoldRecord::from_bytes(&bytes, ContentDigest::sha256(&bytes)).is_err());
    }

    #[test]
    fn timed_records_roundtrip_and_bind_deadline_and_both_time_bounds() -> Result<(), HoldError> {
        let mut held = record();
        held.request.state = HoldState::Until {
            not_before: TimestampNs(10),
        };
        let mut expired = held.clone();
        expired.request.state = HoldState::Expired {
            not_before: TimestampNs(10),
            attested_now: CaptureInterval::new(TimestampNs(10), TimestampNs(12))?,
        };
        expired.predecessor = Some(held.digest());
        for r in [&held, &expired] {
            assert_eq!(HoldRecord::from_bytes(&r.to_bytes(), r.digest())?, *r);
        }
        assert_eq!(held.object_id()?, expired.object_id()?);
        assert_ne!(held.approval(), expired.approval());
        let mut later = held.clone();
        later.request.state = HoldState::Until {
            not_before: TimestampNs(11),
        };
        assert_ne!(later.approval(), held.approval());
        for bounds in [(11, 12), (10, 13)] {
            let mut changed = expired.clone();
            changed.request.state = HoldState::Expired {
                not_before: TimestampNs(10),
                attested_now: CaptureInterval::new(TimestampNs(bounds.0), TimestampNs(bounds.1))?,
            };
            assert_ne!(changed.approval(), expired.approval());
        }
        Ok(())
    }

    #[test]
    fn timed_record_truncation_suffix_and_premature_expiry_are_refused() -> Result<(), HoldError> {
        let mut r = record();
        r.request.state = HoldState::Until {
            not_before: TimestampNs(10),
        };
        let bytes = r.to_bytes();
        for length in 0..bytes.len() {
            let prefix = &bytes[..length];
            assert!(HoldRecord::from_bytes(prefix, ContentDigest::sha256(prefix)).is_err());
        }
        let mut suffix = bytes.clone();
        suffix.push(0);
        assert!(HoldRecord::from_bytes(&suffix, ContentDigest::sha256(&suffix)).is_err());
        r.predecessor = Some(r.digest());
        r.request.state = HoldState::Expired {
            not_before: TimestampNs(10),
            attested_now: CaptureInterval::new(TimestampNs(9), TimestampNs(11))?,
        };
        assert!(matches!(
            r.request.validate(),
            Err(HoldError::RetentionNotElapsed)
        ));
        assert!(HoldRecord::from_bytes(&r.to_bytes(), r.digest()).is_err());
        Ok(())
    }

    #[test]
    fn indefinite_records_keep_the_exact_original_v1_encoding() {
        for state in [HoldState::Held, HoldState::Released] {
            let mut r = record();
            r.request.state = state;
            r.predecessor = (state == HoldState::Released).then(|| ContentDigest::sha256(b"prior"));
            // Independent copy of the original v1 field order, not the new state codec.
            let mut e = CanonicalEncoder::new();
            e.bytes(b"FSSHLD01");
            e.u32(1);
            e.text("fss.evidence_hold.v1");
            e.text(&r.request.hold_id);
            e.digest(r.request.import_identity);
            e.u8(if state == HoldState::Held { 0 } else { 1 });
            e.text(&r.request.reason);
            e.text(&r.principal);
            e.text(&r.site);
            r.basis.encode_canonical(&mut e);
            match r.predecessor {
                None => e.u8(0),
                Some(digest) => {
                    e.u8(1);
                    e.digest(digest);
                }
            }
            assert_eq!(r.to_bytes(), e.finish());
        }
    }
}
