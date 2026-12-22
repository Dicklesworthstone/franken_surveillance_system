#![forbid(unsafe_code)]
//! FSS-169. Exact family lookup over the latest authorized object revisions.
//!
//! A caller supplies a freshly resolved grant and an open ledger. Only the ledger
//! can supply pages. Generations are immutable, including their unsealed suffix.
//! Results are cognition and never certify the absence of a physical event.

mod block;
mod coverage;
/// DBSP Z-set incremental search index with Z[X] provenance semiring polynomials (`RC-92`, `RC-T85`).
pub mod dbsp_provenance;
/// Capability- and privacy-redaction pre-filtered hybrid BM25 + semantic RRF search (`RC-11`).
pub mod hybrid;
/// Typed operational memory rows and evidence edges (`FSS-171`).
pub mod memory;
/// Operational memory confidence decay, trauma guard, and anti-pattern inversion (`FSS-172`).
pub mod memory_guard;
/// Immutable curation, supersession, retirement, revival, and hygiene auditing (`FSS-173`).
pub mod memory_curation;
/// Deterministic operational memory context pack with score ledger and pack hash (`FSS-174`).
pub mod context_pack;
/// Capability and policy non-interference proof boundary for operational memory (`FSS-175`).
pub mod memory_non_authority;
mod seal;

pub use coverage::{AbsenceCertificate, CoverageDecision, CoverageGap, CoverageInput};

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{RefUnwindSafe, catch_unwind};
use std::sync::Arc;

use block::Block;
use fss_core::{
    CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest, LedgerAnchor, ObjectId,
};
use fss_ledger::{
    DerivedCacheKind, DerivedGenerationPin, DerivedHighWaterState,
    DurableReferenceLedger as Ledger, HighWaterError, HighWaterPlan, HighWaterProtocol,
    ReplayPageBudget,
};

const MAX_BLOCKS: usize = 256;
const MAX_DELTA_BLOCKS: usize = 32;
const MAX_DOCS: u32 = 65_536;
const MAX_KEYS: usize = 4096;
const MAX_FAMILY: usize = 128;
const MAX_PAGE_BYTES: u64 = 1 << 20;

/// A stable failure with its safe next action. No requested or hidden IDs are echoed.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Error {
    /// Resolve a fresh grant before any further operation.
    Unauthorized,
    /// Correct invalid input. Do not silently normalize the term.
    Malformed,
    /// Increase the requested work within the hard cap or narrow the projection.
    Budget,
    /// Seal the current prefix before retrying the same page.
    SealRequired,
    /// Reopen the authoritative ledger and rebuild on the correct lineage.
    Stale,
    /// Resolve an indeterminate append with the ledger owner before reading.
    Reconcile,
    /// No generation returned. Reauthorize before retrying from the prior pin.
    Cancelled,
    /// Isolate the failing caller or derived data. Rebuild from canonical input.
    Quarantined,
    /// Reopen and verify the spool. A staged object may exist without publication.
    Indeterminate,
    /// A required local object could not be verified. Rebuild from the ledger.
    Unavailable,
    /// Unknown wire version. Rebuild with the matching reader.
    Incompatible,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FSS-169/{self:?}")
    }
}
impl std::error::Error for Error {}

/// Live decision from the caller's capability and cancellation boundary.
#[derive(Clone, Copy)]
pub enum Stop {
    /// Scope or privacy changed.
    Revoked,
    /// Drain without activating staged results.
    Cancelled,
}

/// Exact already-authorized set of object identities, bound to a ledger and grant.
/// The issuer must approve disclosure of the ledger anchor and metadata of these
/// objects. The grant confers no payload, effect, or spool access.
pub struct Projection {
    ids: BTreeSet<ObjectId>,
    lineage: String,
    epoch: u64,
    pin: DerivedGenerationPin,
}

impl Projection {
    /// Bind the issuer's grant identity, allowed set and all indexing semantics.
    pub fn new(
        anchor: &LedgerAnchor,
        grant: ContentDigest,
        ids: BTreeSet<ObjectId>,
    ) -> Result<Self, Error> {
        if ids.is_empty()
            || ids.len() > MAX_KEYS
            || anchor.site_lineage.is_empty()
            || anchor.site_lineage.len() > 256
        {
            return Err(Error::Malformed);
        }
        let mut e = CanonicalEncoder::new();
        e.text("fss.search.family.latest.v1");
        e.text(&anchor.site_lineage);
        e.u64(anchor.ledger_epoch);
        e.digest(grant);
        for id in &ids {
            id.encode_canonical(&mut e);
        }
        let pin = DerivedGenerationPin {
            cache_kind: DerivedCacheKind::Search,
            cache_id: ContentDigest::sha256(&e.finish()).to_text(),
            schema_epoch: anchor.schema_epoch,
            policy_epoch: anchor.policy_epoch,
            privacy_epoch: anchor.privacy_epoch,
            adapter_registry_epoch: anchor.adapter_registry_epoch,
            package_generation: 1,
            preprocess_generation: 1,
            numeric_generation: 1,
            kernel_generation: 1,
            memory_generation: 1,
            calibration_generation: 1,
            model_digest: None,
        };
        Ok(Self {
            ids,
            lineage: anchor.site_lineage.clone(),
            epoch: anchor.ledger_epoch,
            pin,
        })
    }
}

/// Per-operation authority. Supply a live check, including at publication.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    /// Resolved by the caller for this invocation.
    pub projection: &'a Projection,
    /// Polled before I/O, between blocks, and before returning a result.
    pub check: &'a (dyn Fn() -> Result<(), Stop> + RefUnwindSafe),
}

impl Access<'_> {
    fn poll(self) -> Result<(), Error> {
        match catch_unwind(self.check) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(Stop::Revoked)) => Err(Error::Unauthorized),
            Ok(Err(Stop::Cancelled)) => Err(Error::Cancelled),
            Err(_) => Err(Error::Quarantined),
        }
    }

    fn authorize(self, ledger: &Ledger, pin: &DerivedGenerationPin) -> Result<(), Error> {
        self.poll()?;
        let a = &ledger.current().anchor;
        if pin != &self.projection.pin
            || self.projection.lineage != a.site_lineage
            || self.projection.epoch != a.ledger_epoch
            || a.privacy_epoch != pin.privacy_epoch
            || a.policy_epoch != pin.policy_epoch
        {
            return Err(Error::Unauthorized);
        }
        if ledger.pending_append_sequence().is_some() {
            return Err(Error::Reconcile);
        }
        if pin.schema_epoch != a.schema_epoch
            || pin.adapter_registry_epoch != a.adapter_registry_epoch
            || !ledger.store_pin_is_current()
            || ledger.verify_durable_head().is_err()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

/// Exact, case-sensitive family filter. No tokenization or fuzzy matching.
#[derive(Clone, Copy)]
pub struct Query<'a> {
    /// One nonempty family, at most 128 UTF-8 bytes.
    pub family: &'a str,
    /// Maximum returned rows (1 through 256).
    pub limit: usize,
    /// Maximum postings visited, including superseded revisions (1 through 65536).
    pub max_postings: u32,
}

/// Authorized metadata and evidence handle. Payload bytes remain in their owner's custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Hit {
    /// Zero-based absolute revision ordinal within this exact projection.
    pub ordinal: u32,
    /// Canonical object identity.
    pub object: ObjectId,
    /// Exact object generation.
    pub revision: u64,
    /// Closed validity interval in ledger time.
    pub validity: CaptureInterval,
    /// Evidence handle, never authorization to hydrate.
    pub payload: ContentDigest,
}

/// Visibility of a pinned generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Visibility {
    /// No local seal for this high-water mark.
    Provisional,
    /// Verified local root. No claim about remote protection or replication.
    Sealed(ContentDigest),
}

/// A search outcome without a coverage witness cannot make a negative claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvidenceStatus {
    /// One or more matching revisions are available for inspection.
    Matches,
    /// No matching revisions in this projection. Physical absence is unknown.
    Uncertified,
}

/// Exact within the named prefix and scope. Missing hits never imply physical absence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Answer {
    /// Epistemic boundary for this lookup.
    pub status: EvidenceStatus,
    /// Newest interval start first, with ascending canonical object ID on ties.
    pub hits: Vec<Hit>,
    /// Exact query identity, including work and output bounds.
    pub query: ContentDigest,
    /// Authorized generation, ledger cursor, and ordered block commitment.
    pub watermark: DerivedHighWaterState,
    /// Whether the query included unsealed data.
    pub visibility: Visibility,
    /// False while the indexed prefix trails the committed head.
    pub at_head: bool,
    /// Whether the output bound suppressed additional live matches.
    pub truncated: bool,
    /// Number of authorized postings visited.
    pub postings: u32,
    /// Number of block directories consulted.
    pub blocks: usize,
}

/// An immutable search snapshot. Clones share the block payloads.
#[derive(Clone)]
pub struct Generation {
    water: DerivedHighWaterState,
    blocks: Vec<Arc<Block>>,
    latest: BTreeMap<ObjectId, u32>,
    next: u32,
    sealed: usize,
    visibility: Visibility,
}

impl Generation {
    /// Start at this ledger's verified genesis.
    pub fn empty(ledger: &Ledger, access: Access<'_>) -> Result<Self, Error> {
        let pin = &access.projection.pin;
        access.authorize(ledger, pin)?;
        let cursor = ledger.replay_cursor_genesis().map_err(|_| Error::Stale)?;
        let water = DerivedHighWaterState::new(
            pin.clone(),
            cursor,
            ContentDigest::sha256(b"fss.search.blocks.v1"),
        )
        .map_err(|_| Error::Stale)?;
        Ok(Self {
            water,
            blocks: Vec::new(),
            latest: BTreeMap::new(),
            next: 0,
            sealed: 0,
            visibility: Visibility::Provisional,
        })
    }

    fn validate(&self, ledger: &Ledger, access: Access<'_>) -> Result<(), Error> {
        access.authorize(ledger, self.water.generation())?;
        let cursor = self.water.cursor();
        if ledger.replay_cursor_at(cursor.sequence()).as_ref() != Ok(cursor) {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Consume at most one whole canonical batch. Repeated calls at head are idempotent.
    /// A failed step leaves the input snapshot and its absolute ranges untouched.
    pub fn advance(&self, ledger: &Ledger, access: Access<'_>) -> Result<Self, Error> {
        self.validate(ledger, access)?;
        let budget = ReplayPageBudget::new(1, MAX_PAGE_BYTES).map_err(|_| Error::Budget)?;
        let page = match HighWaterProtocol::evaluate_durable(
            ledger,
            &self.water,
            &access.projection.pin,
            budget,
            false,
        ) {
            Ok(HighWaterPlan::UpToDate { .. }) => return Ok(self.clone()),
            Ok(HighWaterPlan::IncrementalCatchUp { page, .. }) => page,
            Ok(HighWaterPlan::Cancelled { .. }) => return Err(Error::Cancelled),
            Ok(HighWaterPlan::BlockedPendingReconciliation { .. }) => return Err(Error::Reconcile),
            Err(HighWaterError::BatchExceedsByteBudget { .. }) => return Err(Error::Budget),
            _ => return Err(Error::Stale),
        };
        if self.blocks.len() == MAX_BLOCKS {
            return Err(Error::Budget);
        }
        if self.blocks.len() - self.sealed == MAX_DELTA_BLOCKS {
            return Err(Error::SealRequired);
        }
        let [batch] = page.batches.as_slice() else {
            return Err(Error::Quarantined);
        };
        let block = Block::build(batch, self.next, self.water.watermark_digest(), access)?;
        let mut next = self.clone();
        for doc in &block.docs {
            next.latest.insert(doc.hit.object.clone(), doc.hit.ordinal);
        }
        next.next += block.docs.len() as u32;
        next.water = self
            .water
            .commit_advance(&page, block.digest, self.water.generation())
            .map_err(|_| Error::Stale)?;
        next.blocks.push(Arc::new(block));
        next.visibility = Visibility::Provisional;
        access.poll()?;
        Ok(next)
    }

    /// Exact latest-revision matching over the pinned prefix. No implicit catch-up.
    pub fn search(
        &self,
        ledger: &Ledger,
        access: Access<'_>,
        query: Query<'_>,
    ) -> Result<Answer, Error> {
        self.validate(ledger, access)?;
        if query.family.is_empty()
            || query.family.len() > MAX_FAMILY
            || !(1..=256).contains(&query.limit)
            || !(1..=MAX_DOCS).contains(&query.max_postings)
        {
            return Err(Error::Malformed);
        }
        let mut e = CanonicalEncoder::new();
        e.text("fss.search.query.v1");
        e.text(query.family);
        e.u32(query.limit as u32);
        e.u32(query.max_postings);
        let mut postings = 0;
        let mut matches = Vec::new();
        for block in &self.blocks {
            access.poll()?;
            for hit in block.lookup(query.family) {
                if postings == query.max_postings {
                    return Err(Error::Budget);
                }
                postings += 1;
                if self.latest.get(&hit.object) == Some(&hit.ordinal) {
                    matches.push(hit);
                }
            }
        }
        matches.sort_unstable_by_key(|h| (std::cmp::Reverse(h.validity.earliest), &h.object));
        access.poll()?;
        Ok(Answer {
            status: if matches.is_empty() {
                EvidenceStatus::Uncertified
            } else {
                EvidenceStatus::Matches
            },
            truncated: matches.len() > query.limit,
            hits: matches.into_iter().take(query.limit).cloned().collect(),
            query: ContentDigest::sha256(&e.finish()),
            watermark: self.water.clone(),
            visibility: self.visibility,
            at_head: self.water.cursor().sequence() == ledger.current().anchor.commit_sequence,
            blocks: self.blocks.len(),
            postings,
        })
    }
}
