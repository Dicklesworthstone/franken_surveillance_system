#![forbid(unsafe_code)]
//! O(1) `Arc`-shared graph snapshot views and deterministic invalidation (`FSS-152`, `fss-x4a.23.2`).
//!
//! Directly composes [`ImmutableGraphProjection`] (`FSS-151`) to give concurrent readers zero-copy
//! O(1) snapshot handles (`Arc`-cloned, never cloning node/edge/CSR buffers) with strict snapshot
//! isolation and explicit fail-closed invalidation across all 12 registered FSS graph universes:
//!
//! - **O(1) shared views (`GraphSnapshotView`):** cloning or acquiring a snapshot view performs a
//!   single `Arc::clone` (`shares_backing_projection` proves `Arc::ptr_eq` identity), allowing
//!   in-flight readers to execute certified algorithms (such as `ALG-BRIDGE-001`) against their
//!   exact immutable anchor even while newer projections publish concurrently.
//! - **Non-collapsing per-universe catalog (`GraphSnapshotCatalog`):** maintains independent
//!   monotonic snapshot generations per [`GraphUniverse`] with bounded history retention and
//!   explicit capability/privacy/authority-generation validation before acquisition or publication.
//! - **Exact typed invalidation (`SnapshotInvalidationReason`):** stale views never silently read
//!   newer state or pass freshness checks; invalidation classifies exact cause (`AnchorAdvanced`,
//!   `AuthorityGenerationChanged`, `PrivacyEpochChanged`, `LineageOrHistoryDiverged`,
//!   `ProjectionReplaced`, or `ExplicitRevocation`).
//! - **Bounded checksummed publication receipts (`FSSGSV01` v1):** sealed under
//!   `fss.graph.snapshot_publication_receipt.v1`.

use std::collections::{BTreeMap, VecDeque};
use std::error::Error;
use std::fmt;
use std::sync::Arc;

use crate::assignment::{AssignmentProblem, NonAssignment};
use crate::coverage::{PLANE_PREFIX, SENSOR_PREFIX, ZONE_PREFIX};
use crate::set_cover::RetainedCoverage;
use crate::temporal::TemporalNetwork;
use fss_core::abstraction::AuthoritativeLedger;
use fss_core::{
    CanonicalDecoder, CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest,
    ContractBasis, EvidenceDeltaBatch, LedgerAnchor, ObjectId, Plane, TimestampNs,
};

use crate::bridges::{BridgeAnalysis, GraphBudget, analyse_bridges};
use crate::graph::GraphError;
use crate::projection::{
    AbsenceBoundary, EdgeHandle, GraphUniverse, ImmutableGraphProjection, MAX_PROJECTION_EDGES,
    NodeHandle, ProjectionAuthorityScope, ProjectionEdge, ProjectionEdgeSpec, ProjectionError,
    ProjectionGeneration, ProjectionNode, ProjectionNodeSpec, ProjectionOrientation,
};

/// Registered digest domain for [`SnapshotPublicationReceipt`] commitments (`FSS-152`).
pub const GRAPH_SNAPSHOT_PUBLICATION_DOMAIN: &str = "fss.graph.snapshot_publication_receipt.v1";
/// Binary wire header magic for serialized snapshot publication receipts.
pub const SNAPSHOT_RECEIPT_MAGIC: [u8; 8] = *b"FSSGSV01";
/// Supported durable format version for [`SnapshotPublicationReceipt`].
pub const SNAPSHOT_RECEIPT_VERSION: u32 = 1;
/// Maximum historical publication receipts retained per universe in [`GraphSnapshotCatalog`].
pub const MAX_RETAINED_SNAPSHOT_HISTORY: usize = 64;
/// Hard ceiling on diagnostic label/reason bytes.
pub const MAX_SNAPSHOT_LABEL_BYTES: usize = 256;
/// Hard ceiling on serialized receipt wire bytes (64 KiB).
pub const MAX_SNAPSHOT_RECEIPT_WIRE_BYTES: usize = 64 * 1024;

/// Exact typed reason a previously acquired [`GraphSnapshotView`] is no longer current.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotInvalidationReason {
    /// Ledger commit sequence advanced past the snapshot's pinned anchor.
    AnchorAdvanced {
        /// Snapshot's pinned commit sequence.
        old_sequence: u64,
        /// Active catalog's current commit sequence.
        new_sequence: u64,
    },
    /// Active authority generation superseded the snapshot's generation.
    AuthorityGenerationChanged {
        /// Snapshot's authority generation.
        old_generation: u64,
        /// Active authority generation.
        new_generation: u64,
    },
    /// Active privacy policy epoch changed (re-projection required to enforce updated redactions).
    PrivacyEpochChanged {
        /// Snapshot's privacy epoch.
        old_epoch: u64,
        /// Active privacy epoch.
        new_epoch: u64,
    },
    /// Site lineage or canonical history chain diverged from the snapshot's basis.
    LineageOrHistoryDiverged,
    /// Projection at the same anchor was replaced by a newer projection digest.
    ProjectionReplaced,
    /// Universe snapshot was explicitly revoked (e.g. privacy/retention revocation or purge).
    ExplicitRevocation {
        /// Machine-readable revocation reason.
        reason: String,
    },
}

/// Non-collapsed freshness verdict for a [`GraphSnapshotView`] against [`GraphSnapshotCatalog`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotFreshness {
    /// View matches the exact active published snapshot for its universe.
    Current,
    /// View is stale or invalidated; caller must re-acquire a fresh snapshot view before acting.
    Invalidated {
        /// Exact typed invalidation cause.
        reason: SnapshotInvalidationReason,
        /// Current monotonic view generation of the catalog for this universe (0 if revoked).
        current_view_generation: u64,
        /// Current active projection digest if a replacement is published (`None` if revoked).
        current_projection_digest: Option<ContentDigest>,
    },
}

/// Safe operator/agent recovery guidance for a refused snapshot operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SnapshotGuidance {
    /// Re-authorize revoked capability, privacy epoch, authority generation, or universe scope.
    ReauthorizeSnapshot,
    /// Re-acquire a current O(1) snapshot view from the catalog and refresh generational handles.
    ReacquireCurrentSnapshot,
    /// Publish an authorized immutable projection for this universe before querying.
    PublishInitialProjection,
    /// Repair regressed anchor sequence or invalid revocation/input labels.
    RepairSnapshotInput,
    /// Cooperative cancellation observed; retry when ready.
    RetryWhenReady,
    /// Reject corrupt or unsupported binary receipt bytes.
    RejectCorruptReceipt,
}

/// Typed error returned by [`GraphSnapshotView`], [`GraphSnapshotCatalog`], or receipt codec.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SnapshotViewError {
    /// Underlying projection error (e.g. stale handle or revoked authority).
    Projection(ProjectionError),
    /// Underlying certified graph algorithm error.
    Algorithm(GraphError),
    /// Active authority/privacy/generation disagreed with projection or catalog state.
    AuthorityMismatch(String),
    /// No active snapshot is currently published for `universe` (never published or revoked).
    UniverseUnavailable {
        /// Requested universe.
        universe: GraphUniverse,
        /// Optional explicit revocation reason if revoked.
        revocation_reason: Option<String>,
    },
    /// Publication attempted to regress `commit_sequence` within the same site lineage.
    AnchorRegression {
        /// Previously published sequence.
        previous_sequence: u64,
        /// Attempted regressed sequence.
        attempted_sequence: u64,
    },
    /// Operation required a current snapshot, but the supplied view was invalidated.
    ViewInvalidated {
        /// Exact invalidation cause.
        reason: SnapshotInvalidationReason,
    },
    /// Cooperative cancellation observed before completing publish/acquire.
    Cancelled,
    /// Invalid label or bound exceeded.
    InvalidInput(String),
    /// Wire length exceeded hard protocol ceiling.
    BoundsExceeded {
        /// Observed bytes.
        observed: usize,
        /// Hard ceiling.
        maximum: usize,
    },
    /// Binary receipt lacked [`SNAPSHOT_RECEIPT_MAGIC`].
    InvalidMagic,
    /// Binary receipt declared an unsupported version.
    UnsupportedVersion {
        /// Observed version.
        version: u32,
    },
    /// Binary receipt was truncated, non-canonical, or malformed.
    MalformedWire(String),
    /// Receipt canonical checksum failed verification.
    ChecksumMismatch,
    /// Canonical encoder failure.
    Encoding(String),
}

impl SnapshotViewError {
    /// Stable canonical machine error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Projection(_) => "ERR-GRAPH-SNAPSHOT-PROJECTION-001",
            Self::Algorithm(_) => "ERR-GRAPH-SNAPSHOT-ALGORITHM-001",
            Self::AuthorityMismatch(_) => "ERR-GRAPH-SNAPSHOT-AUTHORITY-001",
            Self::UniverseUnavailable { .. } => "ERR-GRAPH-SNAPSHOT-UNAVAILABLE-001",
            Self::AnchorRegression { .. } => "ERR-GRAPH-SNAPSHOT-ANCHOR-REGRESSION-001",
            Self::ViewInvalidated { .. } => "ERR-GRAPH-SNAPSHOT-INVALIDATED-001",
            Self::Cancelled => "ERR-GRAPH-SNAPSHOT-CANCELLED-001",
            Self::InvalidInput(_) => "ERR-GRAPH-SNAPSHOT-INVALID-INPUT-001",
            Self::BoundsExceeded { .. } => "ERR-GRAPH-SNAPSHOT-BOUNDS-001",
            Self::InvalidMagic => "ERR-GRAPH-SNAPSHOT-INVALID-MAGIC-001",
            Self::UnsupportedVersion { .. } => "ERR-GRAPH-SNAPSHOT-UNSUPPORTED-VERSION-001",
            Self::MalformedWire(_) => "ERR-GRAPH-SNAPSHOT-MALFORMED-WIRE-001",
            Self::ChecksumMismatch => "ERR-GRAPH-SNAPSHOT-CHECKSUM-MISMATCH-001",
            Self::Encoding(_) => "ERR-GRAPH-SNAPSHOT-ENCODING-001",
        }
    }

    /// Safe operator/agent recovery guidance.
    #[must_use]
    pub const fn guidance(&self) -> SnapshotGuidance {
        match self {
            Self::Projection(ProjectionError::StaleHandleGeneration { .. })
            | Self::ViewInvalidated { .. } => SnapshotGuidance::ReacquireCurrentSnapshot,
            Self::Projection(ProjectionError::AuthorityRevoked(_))
            | Self::Projection(ProjectionError::StaleAuthorityGeneration { .. })
            | Self::AuthorityMismatch(_) => SnapshotGuidance::ReauthorizeSnapshot,
            Self::UniverseUnavailable { .. } => SnapshotGuidance::PublishInitialProjection,
            Self::AnchorRegression { .. }
            | Self::InvalidInput(_)
            | Self::BoundsExceeded { .. }
            | Self::Projection(_)
            | Self::Algorithm(_) => SnapshotGuidance::RepairSnapshotInput,
            Self::Cancelled => SnapshotGuidance::RetryWhenReady,
            Self::InvalidMagic
            | Self::UnsupportedVersion { .. }
            | Self::MalformedWire(_)
            | Self::ChecksumMismatch
            | Self::Encoding(_) => SnapshotGuidance::RejectCorruptReceipt,
        }
    }
}

impl fmt::Display for SnapshotViewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {self:?}", self.code())
    }
}

impl Error for SnapshotViewError {}

impl From<ProjectionError> for SnapshotViewError {
    fn from(value: ProjectionError) -> Self {
        Self::Projection(value)
    }
}

impl From<GraphError> for SnapshotViewError {
    fn from(value: GraphError) -> Self {
        Self::Algorithm(value)
    }
}

/// O(1) `Arc`-shared read-only snapshot view pinned to one immutable [`ImmutableGraphProjection`].
///
/// Cloning a `GraphSnapshotView` performs a single atomic reference-count increment (zero node,
/// edge, or CSR copying) and preserves full snapshot isolation across concurrent catalog updates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphSnapshotView {
    view_generation: u64,
    scope_fingerprint: ContentDigest,
    projection: Arc<ImmutableGraphProjection>,
    record: Option<Arc<PublishedRecord>>,
}

/// Live read for a committed graph input. The evaluation instant is
/// independent of any relative clock within the input.
#[derive(Clone, Copy)]
pub struct CommittedGraphRead<'a> {
    /// Current durable head, borrowed for the entire operation.
    pub head: &'a AuthoritativeLedger<'a>,
    /// Exact contract under which the record was produced.
    pub basis: &'a ContractBasis,
    /// Instant at which the record must still be valid.
    pub at: TimestampNs,
}

/// The same live read used for committed temporal schedules.
pub type TemporalRead<'a> = CommittedGraphRead<'a>;

#[derive(Clone, Debug, Eq, PartialEq)]
enum RecordInput {
    Schedule(TemporalNetwork),
    Assignment(AssignmentProblem, NonAssignment),
    Coverage(Box<RetainedCoverage>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct PublishedRecord {
    input: RecordInput,
    basis: ContentDigest,
    batch: ContentDigest,
    validity: CaptureInterval,
}

fn record_mismatch() -> SnapshotViewError {
    SnapshotViewError::AuthorityMismatch(
        "graph record outside the current authorized snapshot".into(),
    )
}

fn valid_at(validity: CaptureInterval, at: TimestampNs) -> bool {
    validity.earliest <= at && at <= validity.latest
}

fn hidden_coverage_node(id: &str, authority: &ProjectionAuthorityScope) -> bool {
    let hidden = &authority.redacted_node_ids;
    if let Some(sensor) = id.strip_prefix(SENSOR_PREFIX) {
        hidden.contains(sensor) || hidden.contains(&format!("camera/{sensor}"))
    } else if let Some(zone) = id.strip_prefix(ZONE_PREFIX) {
        hidden.contains(zone) || hidden.contains(&format!("cell/{zone}"))
    } else {
        id.strip_prefix(PLANE_PREFIX)
            .is_some_and(|site| hidden.contains(site))
    }
}

impl GraphSnapshotView {
    pub(crate) fn scope_fingerprint(&self) -> ContentDigest {
        self.scope_fingerprint
    }

    pub(crate) fn coverage(
        &self,
        read: CommittedGraphRead<'_>,
        weighted: bool,
    ) -> Result<&RetainedCoverage, SnapshotViewError> {
        match self.current_input(read)? {
            RecordInput::Coverage(c) if c.weighted().is_some() == weighted => Ok(c),
            _ => Err(record_mismatch()),
        }
    }

    pub(crate) fn check_committed_read(
        &self,
        read: CommittedGraphRead<'_>,
    ) -> Result<(), SnapshotViewError> {
        self.current_input(read).map(|_| ())
    }

    fn current_input(
        &self,
        read: CommittedGraphRead<'_>,
    ) -> Result<&RecordInput, SnapshotViewError> {
        let record = self.record.as_ref().ok_or_else(record_mismatch)?;
        if read.head.anchor() != self.anchor()
            || read.head.committed_roots() != Some((record.batch, self.history_root()))
        {
            return Err(SnapshotViewError::ViewInvalidated {
                reason: SnapshotInvalidationReason::LineageOrHistoryDiverged,
            });
        }
        if read.basis.validate().is_err()
            || read.basis.basis_digest() != record.basis
            || !valid_at(record.validity, read.at)
        {
            return Err(record_mismatch());
        }
        Ok(&record.input)
    }

    pub(crate) fn schedule(
        &self,
        read: TemporalRead<'_>,
    ) -> Result<&TemporalNetwork, SnapshotViewError> {
        match self.current_input(read)? {
            RecordInput::Schedule(network) => Ok(network),
            _ => Err(record_mismatch()),
        }
    }

    pub(crate) fn assignment(
        &self,
        read: CommittedGraphRead<'_>,
    ) -> Result<(&AssignmentProblem, NonAssignment), SnapshotViewError> {
        match self.current_input(read)? {
            RecordInput::Assignment(problem, policy) => Ok((problem, *policy)),
            _ => Err(record_mismatch()),
        }
    }

    /// Monotonic catalog view generation assigned on publication (`>= 1`).
    #[must_use]
    pub const fn view_generation(&self) -> u64 {
        self.view_generation
    }

    /// Exact typed graph universe of this snapshot.
    #[must_use]
    pub fn universe(&self) -> GraphUniverse {
        self.projection.universe()
    }

    /// Exact pinned ledger anchor.
    #[must_use]
    pub fn anchor(&self) -> &LedgerAnchor {
        self.projection.anchor()
    }

    /// Exact pinned canonical history-chain root.
    #[must_use]
    pub fn history_root(&self) -> ContentDigest {
        self.projection.history_root()
    }

    /// Exact cryptographic generation stamp bound to all handles issued by this view.
    #[must_use]
    pub fn generation(&self) -> ProjectionGeneration {
        self.projection.generation()
    }

    /// Non-collapsed absence boundary preserved by this view.
    #[must_use]
    pub fn absence_boundary(&self) -> &AbsenceBoundary {
        self.projection.absence_boundary()
    }

    /// Borrow the underlying immutable projection directly without copying.
    #[must_use]
    pub fn projection(&self) -> &ImmutableGraphProjection {
        &self.projection
    }

    /// Proves O(1) zero-copy backing-projection sharing (`Arc::ptr_eq`).
    #[must_use]
    pub fn shares_backing_projection(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.projection, &other.projection)
    }

    /// Current live strong reference count of the shared `Arc<ImmutableGraphProjection>`.
    #[must_use]
    pub fn strong_ref_count(&self) -> usize {
        Arc::strong_count(&self.projection)
    }

    /// Looks up a generational [`NodeHandle`] by stable external `node_id`.
    #[must_use]
    pub fn handle_for_node_id(&self, node_id: &str) -> Option<NodeHandle> {
        self.projection.handle_for_node_id(node_id)
    }

    /// Dereferences `handle`, failing closed on stale or cross-snapshot generation handles.
    pub fn node(&self, handle: NodeHandle) -> Result<&ProjectionNode, SnapshotViewError> {
        Ok(self.projection.node(handle)?)
    }

    /// Dereferences `handle`, failing closed on stale or cross-snapshot generation handles.
    pub fn edge(&self, handle: EdgeHandle) -> Result<&ProjectionEdge, SnapshotViewError> {
        Ok(self.projection.edge(handle)?)
    }

    /// Expands canonical neighbors for `handle`, failing closed on stale generation handles.
    pub fn neighbors(
        &self,
        handle: NodeHandle,
    ) -> Result<Vec<(NodeHandle, EdgeHandle)>, SnapshotViewError> {
        Ok(self.projection.neighbors(handle)?)
    }

    /// Runs certified `ALG-BRIDGE-001` (`analyse_bridges`) over this immutable snapshot view.
    pub fn analyse_bridges(
        &self,
        root: Option<&str>,
        budget: GraphBudget,
    ) -> Result<BridgeAnalysis, SnapshotViewError> {
        let simple = self.projection.to_undirected_simple_graph()?;
        Ok(analyse_bridges(&simple, root, budget)?)
    }
}

/// Sealed receipt recording one atomic snapshot publication into [`GraphSnapshotCatalog`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotPublicationReceipt {
    /// Wire format version (`SNAPSHOT_RECEIPT_VERSION`).
    pub format_version: u32,
    /// Graph universe updated by this publication.
    pub universe: GraphUniverse,
    /// Monotonic view generation assigned to the newly published snapshot (`>= 1`).
    pub view_generation: u64,
    /// Previous view generation replaced (`0` on initial publication).
    pub previous_view_generation: u64,
    /// Exact ledger commit sequence pinned by the published snapshot.
    pub anchor_sequence: u64,
    /// Authority generation pinned by the published snapshot.
    pub authority_generation: u64,
    /// Privacy policy epoch pinned by the published snapshot.
    pub privacy_epoch: u64,
    /// Digest of the newly published [`ImmutableGraphProjection`].
    pub projection_digest: ContentDigest,
    /// Digest of the superseded projection, if any.
    pub superseded_projection_digest: Option<ContentDigest>,
    /// A coverage commitment was declared. Publication alone proves no negative query.
    pub coverage_declared_complete: bool,
    /// Domain-separated SHA-256 commitment (`fss.graph.snapshot_publication_receipt.v1`).
    pub receipt_digest: ContentDigest,
}

impl SnapshotPublicationReceipt {
    /// Recomputes the domain-separated SHA-256 commitment.
    pub fn compute_digest(&self) -> Result<ContentDigest, SnapshotViewError> {
        let mut enc = CanonicalEncoder::new();
        enc.text(GRAPH_SNAPSHOT_PUBLICATION_DOMAIN);
        self.encode_body(&mut enc);
        let bytes = enc
            .finish_checked()
            .map_err(|e| SnapshotViewError::Encoding(e.to_string()))?;
        Ok(ContentDigest::sha256(&bytes))
    }

    fn verify_self(&self) -> Result<(), SnapshotViewError> {
        if self.format_version != SNAPSHOT_RECEIPT_VERSION {
            return Err(SnapshotViewError::UnsupportedVersion {
                version: self.format_version,
            });
        }
        if self.view_generation == 0 || self.previous_view_generation >= self.view_generation {
            return Err(SnapshotViewError::MalformedWire(
                "view_generation must be >= 1 and strictly greater than previous_view_generation"
                    .to_owned(),
            ));
        }
        if (self.previous_view_generation > 0) != self.superseded_projection_digest.is_some() {
            return Err(SnapshotViewError::MalformedWire(
                "superseded_projection_digest must be present iff previous_view_generation > 0"
                    .to_owned(),
            ));
        }
        if self.compute_digest()? != self.receipt_digest {
            return Err(SnapshotViewError::ChecksumMismatch);
        }
        Ok(())
    }

    fn encode_body(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.format_version);
        enc.text(self.universe.as_str());
        enc.u64(self.view_generation);
        enc.u64(self.previous_view_generation);
        enc.u64(self.anchor_sequence);
        enc.u64(self.authority_generation);
        enc.u64(self.privacy_epoch);
        enc.digest(self.projection_digest);
        match self.superseded_projection_digest {
            Some(d) => {
                enc.u8(1);
                enc.digest(d);
            }
            None => enc.u8(0),
        }
        enc.bool(self.coverage_declared_complete);
    }

    /// Encodes this publication receipt into bounded checksummed binary bytes (`FSSGSV01` v1).
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, SnapshotViewError> {
        self.verify_self()?;
        let mut enc = CanonicalEncoder::new();
        self.encode_body(&mut enc);
        enc.digest(self.receipt_digest);
        let body = enc
            .finish_checked()
            .map_err(|e| SnapshotViewError::Encoding(e.to_string()))?;
        let total = SNAPSHOT_RECEIPT_MAGIC
            .len()
            .saturating_add(4)
            .saturating_add(body.len());
        if total > MAX_SNAPSHOT_RECEIPT_WIRE_BYTES {
            return Err(SnapshotViewError::BoundsExceeded {
                observed: total,
                maximum: MAX_SNAPSHOT_RECEIPT_WIRE_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&SNAPSHOT_RECEIPT_MAGIC);
        out.extend_from_slice(&self.format_version.to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Cold-decodes and verifies a binary [`SnapshotPublicationReceipt`] (`FSSGSV01` v1).
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, SnapshotViewError> {
        if bytes.len() > MAX_SNAPSHOT_RECEIPT_WIRE_BYTES {
            return Err(SnapshotViewError::BoundsExceeded {
                observed: bytes.len(),
                maximum: MAX_SNAPSHOT_RECEIPT_WIRE_BYTES,
            });
        }
        if bytes.len() < 12 || bytes[..8] != SNAPSHOT_RECEIPT_MAGIC {
            return Err(SnapshotViewError::InvalidMagic);
        }
        let header_ver = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if header_ver != SNAPSHOT_RECEIPT_VERSION {
            return Err(SnapshotViewError::UnsupportedVersion {
                version: header_ver,
            });
        }
        let mut dec = CanonicalDecoder::new(&bytes[12..]);
        let format_version = dec
            .u32()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        if format_version != header_ver {
            return Err(SnapshotViewError::UnsupportedVersion {
                version: format_version,
            });
        }
        let universe = parse_universe(
            dec.text()
                .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?,
        )?;
        let view_generation = dec
            .u64()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let previous_view_generation = dec
            .u64()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let anchor_sequence = dec
            .u64()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let authority_generation = dec
            .u64()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let privacy_epoch = dec
            .u64()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let projection_digest = dec
            .digest()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let superseded_projection_digest = match dec
            .u8()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?
        {
            0 => None,
            1 => Some(
                dec.digest()
                    .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?,
            ),
            other => {
                return Err(SnapshotViewError::MalformedWire(format!(
                    "invalid superseded tag {other}"
                )));
            }
        };
        let coverage_declared_complete = dec
            .bool()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        let stored_digest = dec
            .digest()
            .map_err(|e| SnapshotViewError::MalformedWire(e.to_string()))?;
        dec.ensure_finished().map_err(|_| {
            SnapshotViewError::MalformedWire("trailing bytes after snapshot receipt".to_owned())
        })?;

        let receipt = Self {
            format_version,
            universe,
            view_generation,
            previous_view_generation,
            anchor_sequence,
            authority_generation,
            privacy_epoch,
            projection_digest,
            superseded_projection_digest,
            coverage_declared_complete,
            receipt_digest: stored_digest,
        };
        receipt.verify_self()?;
        Ok(receipt)
    }
}

#[derive(Clone, Debug)]
struct UniverseSlot {
    next_generation: u64,
    /// Persists the highest published `(site_lineage, commit_sequence)` even across explicit
    /// revocations so a revoked universe cannot be rolled back to a stale anchor!
    last_published_anchor: Option<(String, u64)>,
    active: Option<GraphSnapshotView>,
    revocation_reason: Option<String>,
    history: VecDeque<SnapshotPublicationReceipt>,
}

impl Default for UniverseSlot {
    fn default() -> Self {
        Self {
            next_generation: 1,
            last_published_anchor: None,
            active: None,
            revocation_reason: None,
            history: VecDeque::new(),
        }
    }
}

/// Multi-universe catalog publishing O(1) `Arc`-shared [`GraphSnapshotView`] instances with
/// deterministic invalidation tracking (`FSS-152`).
#[derive(Clone, Debug, Default)]
pub struct GraphSnapshotCatalog {
    slots: BTreeMap<GraphUniverse, UniverseSlot>,
}

impl GraphSnapshotCatalog {
    /// Creates an empty snapshot catalog.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    /// Atomically publishes an authorized [`ImmutableGraphProjection`] as the current O(1)
    /// `Arc`-shared view for its [`GraphUniverse`].
    ///
    /// Existing readers holding prior [`GraphSnapshotView`] clones retain full immutable access
    /// to their pinned projection while freshness checks immediately report exact invalidation.
    pub fn publish(
        &mut self,
        projection: ImmutableGraphProjection,
        authority: &ProjectionAuthorityScope,
        cancelled: bool,
    ) -> Result<SnapshotPublicationReceipt, SnapshotViewError> {
        self.publish_inner(projection, authority, None, &|| cancelled)
    }

    /// Publish the complete schedule committed by one cognition object in the
    /// head batch. A generic G_time projection omits waits and departure windows,
    /// so only this path installs a network for temporal execution.
    pub fn publish_temporal(
        &mut self,
        read: TemporalRead<'_>,
        batch: &EvidenceDeltaBatch,
        object: &ObjectId,
        network: TemporalNetwork,
        authority: &ProjectionAuthorityScope,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SnapshotPublicationReceipt, SnapshotViewError> {
        self.publish_record(
            read,
            batch,
            object,
            RecordInput::Schedule(network),
            authority,
            cancelled,
        )
    }

    /// Install one committed bipartite assignment domain for both the optimum
    /// and the k-best prefix. Each item must have a distinct visible node ID.
    #[allow(clippy::too_many_arguments)]
    pub fn publish_assignment(
        &mut self,
        read: CommittedGraphRead<'_>,
        batch: &EvidenceDeltaBatch,
        object: &ObjectId,
        problem: AssignmentProblem,
        policy: NonAssignment,
        authority: &ProjectionAuthorityScope,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SnapshotPublicationReceipt, SnapshotViewError> {
        self.publish_record(
            read,
            batch,
            object,
            RecordInput::Assignment(problem, policy),
            authority,
            cancelled,
        )
    }

    /// Publish a retained SensorCoverageGraph and its complete selection objective.
    /// Historical incidence does not certify live detection or physical absence.
    pub fn publish_coverage(
        &mut self,
        read: CommittedGraphRead<'_>,
        batch: &EvidenceDeltaBatch,
        object: &ObjectId,
        selection: RetainedCoverage,
        authority: &ProjectionAuthorityScope,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SnapshotPublicationReceipt, SnapshotViewError> {
        self.publish_record(
            read,
            batch,
            object,
            RecordInput::Coverage(Box::new(selection)),
            authority,
            cancelled,
        )
    }

    fn publish_record(
        &mut self,
        read: CommittedGraphRead<'_>,
        batch: &EvidenceDeltaBatch,
        object: &ObjectId,
        input: RecordInput,
        authority: &ProjectionAuthorityScope,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SnapshotPublicationReceipt, SnapshotViewError> {
        if cancelled() {
            return Err(SnapshotViewError::Cancelled);
        }
        let (universe, family, revision_domain) = match &input {
            RecordInput::Schedule(_) => (
                GraphUniverse::GTime,
                "temporal_projection",
                "fss.graph.temporal_revision.v1",
            ),
            RecordInput::Assignment(..) => (
                GraphUniverse::GAssoc,
                "assignment_projection",
                "fss.graph.assignment_revision.v1",
            ),
            RecordInput::Coverage(_) => (
                GraphUniverse::HVis,
                "coverage_projection",
                "fss.graph.coverage_revision.v1",
            ),
        };
        validate_authority_for_universe(authority, universe)?;
        let (batch_digest, history) = read.head.committed_roots().ok_or_else(record_mismatch)?;
        if authority.privacy_epoch != read.head.anchor().privacy_epoch
            || !authority.allowed_planes.contains(&Plane::Cognition)
            || authority.redacted_node_ids.contains(object.as_str())
            || batch.new_anchor != *read.head.anchor()
            || batch.batch_digest != batch_digest
            || batch.computed_digest() != batch_digest
        {
            return Err(record_mismatch());
        }
        let mut records = batch
            .deltas
            .iter()
            .filter(|delta| &delta.object_id == object);
        let record = records.next().ok_or_else(record_mismatch)?;
        if records.next().is_some()
            || record.plane != Plane::Cognition
            || record.family != family
            || !valid_at(record.validity, read.at)
        {
            return Err(record_mismatch());
        }
        let mut unsupported = Vec::new();
        let (first, second, edge_count) = match &input {
            RecordInput::Schedule(net) => (net.ids(), &[][..], net.transits().len()),
            RecordInput::Assignment(problem, _) => {
                (problem.left(), problem.right(), problem.pairs().len())
            }
            RecordInput::Coverage(c) => {
                let projection = c.projection();
                if projection.plane.strip_prefix(PLANE_PREFIX)
                    != Some(read.head.anchor().site_lineage.as_str())
                {
                    return Err(record_mismatch());
                }
                // A requested zone with no records is still part of the objective.
                for zone in c.support().elements() {
                    let id = format!("{ZONE_PREFIX}{zone}");
                    if projection.graph.index_of(&id).is_none() {
                        unsupported.push(id);
                    }
                }
                (
                    projection.graph.ids(),
                    unsupported.as_slice(),
                    projection.graph.edge_count(),
                )
            }
        };
        if (first.is_empty() && second.is_empty()) || edge_count > MAX_PROJECTION_EDGES {
            return Err(record_mismatch());
        }
        // Bind the exact object revision even when two objects share a payload.
        // Never trim a hidden candidate after committing the whole input.
        let revision = record.canonical_digest(revision_domain);
        let mut nodes = Vec::with_capacity(first.len() + second.len());
        for id in first.iter().chain(second) {
            if cancelled() {
                return Err(SnapshotViewError::Cancelled);
            }
            if authority.redacted_node_ids.contains(id)
                || (universe == GraphUniverse::HVis && hidden_coverage_node(id, authority))
            {
                return Err(record_mismatch());
            }
            nodes.push(ProjectionNodeSpec {
                node_id: id.clone(),
                plane: Plane::Cognition,
                payload_digest: revision,
            });
        }
        let digest = match &input {
            RecordInput::Schedule(net) => net.record_digest(read.basis)?,
            RecordInput::Assignment(problem, policy) => {
                problem.record_digest(read.basis, *policy)?
            }
            RecordInput::Coverage(c) => c.record_digest(read.basis)?,
        };
        if record.payload_digest != digest {
            return Err(record_mismatch());
        }
        let mut edges = Vec::with_capacity(edge_count);
        let mut add = |from: &str, to: &str, relation: &str, weight| {
            if cancelled() {
                return Err(SnapshotViewError::Cancelled);
            }
            edges.push(ProjectionEdgeSpec {
                source_id: from.to_owned(),
                target_id: to.to_owned(),
                relation: relation.to_owned(),
                weight,
            });
            Ok(())
        };
        match &input {
            RecordInput::Schedule(net) => {
                for &(from, to, transit) in net.transits() {
                    add(
                        &first[from as usize],
                        &first[to as usize],
                        "transit",
                        transit.min_travel,
                    )?;
                }
            }
            RecordInput::Assignment(problem, _) => {
                for &(left, right, cost) in problem.pairs() {
                    add(
                        &first[left as usize],
                        &second[right as usize],
                        "match",
                        cost,
                    )?;
                }
            }
            RecordInput::Coverage(c) => {
                // The retained graph has a plane root, sensor nodes and positive
                // sensor-zone memberships. The revision binds the witness counts.
                for &(a, b) in c.projection().graph.edges() {
                    add(
                        &first[a as usize],
                        &first[b as usize],
                        "retained_support",
                        1,
                    )?;
                }
            }
        }
        if cancelled() {
            return Err(SnapshotViewError::Cancelled);
        }
        let projection = ImmutableGraphProjection::build_for_query(
            universe,
            if universe == GraphUniverse::HVis {
                ProjectionOrientation::Undirected
            } else {
                ProjectionOrientation::Directed
            },
            batch.new_anchor.clone(),
            history,
            authority,
            nodes,
            edges,
            AbsenceBoundary::UncertifiedOrRedacted {
                redacted_node_count: 0,
                suppressed_edge_count: 0,
                reason: "coverage_gap".into(),
            },
            false,
        )?;
        let record = PublishedRecord {
            input,
            basis: read.basis.basis_digest(),
            batch: batch_digest,
            validity: record.validity,
        };
        self.publish_inner(projection, authority, Some(Arc::new(record)), cancelled)
    }

    fn publish_inner(
        &mut self,
        projection: ImmutableGraphProjection,
        authority: &ProjectionAuthorityScope,
        record: Option<Arc<PublishedRecord>>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SnapshotPublicationReceipt, SnapshotViewError> {
        if cancelled() {
            return Err(SnapshotViewError::Cancelled);
        }
        validate_authority_for_universe(authority, projection.universe())?;
        let p_gen = projection.generation();
        if p_gen.authority_generation != authority.authority_generation
            || p_gen.privacy_epoch != authority.privacy_epoch
        {
            return Err(SnapshotViewError::AuthorityMismatch(format!(
                "projection auth/privacy ({}/{}) differs from active scope ({}/{})",
                p_gen.authority_generation,
                p_gen.privacy_epoch,
                authority.authority_generation,
                authority.privacy_epoch
            )));
        }
        // Verify projection itself contains zero nodes violating `authority` planes or redactions!
        for h in projection.node_handles() {
            if cancelled() {
                return Err(SnapshotViewError::Cancelled);
            }
            let n = projection.node(h)?;
            if !authority.allowed_planes.contains(&n.plane)
                || authority.redacted_node_ids.contains(&n.node_id)
            {
                return Err(SnapshotViewError::AuthorityMismatch(
                    "projection contains an entity outside the active scope".to_owned(),
                ));
            }
        }
        let projection = projection.for_publication(authority)?;
        let p_gen = projection.generation();
        let scope_fingerprint = authority_scope_fingerprint(authority)?;

        let universe = projection.universe();
        let slot = self.slots.entry(universe).or_default();
        if let Some((ref prev_lineage, prev_seq)) = slot.last_published_anchor
            && prev_lineage == &projection.anchor().site_lineage
            && projection.anchor().commit_sequence < prev_seq
        {
            return Err(SnapshotViewError::AnchorRegression {
                previous_sequence: prev_seq,
                attempted_sequence: projection.anchor().commit_sequence,
            });
        }
        let (previous_view_generation, superseded_projection_digest) = match &slot.active {
            Some(prev) => (
                prev.view_generation,
                Some(prev.generation().projection_digest),
            ),
            None => (0, None),
        };

        let view_generation = slot.next_generation;
        let next_generation = view_generation.checked_add(1).ok_or_else(|| {
            SnapshotViewError::InvalidInput("snapshot generation exhausted".into())
        })?;
        let coverage_declared_complete = projection.absence_boundary().certifies_absence();
        let anchor_sequence = projection.anchor().commit_sequence;
        let site_lineage = projection.anchor().site_lineage.clone();
        let projection_digest = p_gen.projection_digest;

        let new_view = GraphSnapshotView {
            view_generation,
            scope_fingerprint,
            projection: Arc::new(projection),
            record,
        };

        let mut receipt = SnapshotPublicationReceipt {
            format_version: SNAPSHOT_RECEIPT_VERSION,
            universe,
            view_generation,
            previous_view_generation,
            anchor_sequence,
            authority_generation: p_gen.authority_generation,
            privacy_epoch: p_gen.privacy_epoch,
            projection_digest,
            superseded_projection_digest,
            coverage_declared_complete,
            receipt_digest: ContentDigest::sha256(b"unsealed-snapshot-receipt"),
        };
        receipt.receipt_digest = receipt.compute_digest()?;
        if cancelled() {
            return Err(SnapshotViewError::Cancelled);
        }
        slot.next_generation = next_generation;
        slot.last_published_anchor = Some((site_lineage, anchor_sequence));
        slot.active = Some(new_view);
        slot.revocation_reason = None;
        if slot.history.len() >= MAX_RETAINED_SNAPSHOT_HISTORY {
            slot.history.pop_front();
        }
        slot.history.push_back(receipt.clone());
        Ok(receipt)
    }

    /// Acquires an O(1) `Arc`-cloned [`GraphSnapshotView`] for `universe` after enforcing active
    /// capability, privacy epoch, and authority generation equality.
    pub fn acquire_view(
        &self,
        universe: GraphUniverse,
        authority: &ProjectionAuthorityScope,
        cancelled: bool,
    ) -> Result<GraphSnapshotView, SnapshotViewError> {
        if cancelled {
            return Err(SnapshotViewError::Cancelled);
        }
        validate_authority_for_universe(authority, universe)?;
        let Some(slot) = self.slots.get(&universe) else {
            return Err(SnapshotViewError::UniverseUnavailable {
                universe,
                revocation_reason: None,
            });
        };
        let Some(active) = &slot.active else {
            return Err(SnapshotViewError::UniverseUnavailable {
                universe,
                revocation_reason: slot.revocation_reason.clone(),
            });
        };
        let a_gen = active.generation();
        let caller_scope = authority_scope_fingerprint(authority)?;
        if a_gen.authority_generation != authority.authority_generation
            || a_gen.privacy_epoch != authority.privacy_epoch
            || active.scope_fingerprint != caller_scope
        {
            return Err(SnapshotViewError::AuthorityMismatch(format!(
                "active snapshot auth/privacy/scope ({}/{}) does not match caller ({}/{}); re-project before reading",
                a_gen.authority_generation,
                a_gen.privacy_epoch,
                authority.authority_generation,
                authority.privacy_epoch
            )));
        }
        // O(1) Arc clone — zero node/edge/CSR copying!
        Ok(active.clone())
    }

    /// Explicitly revokes the active snapshot for `universe` (e.g. privacy/retention revocation).
    ///
    /// Already-cloned views remain memory-safe and immutable, while freshness checks immediately
    /// report [`SnapshotInvalidationReason::ExplicitRevocation`] and new acquisitions fail closed.
    pub fn revoke_universe(
        &mut self,
        universe: GraphUniverse,
        reason: &str,
    ) -> Result<(), SnapshotViewError> {
        if reason.is_empty()
            || reason.len() > MAX_SNAPSHOT_LABEL_BYTES
            || reason.chars().any(char::is_control)
        {
            return Err(SnapshotViewError::InvalidInput(
                "revocation reason must be 1..=256 non-control UTF-8 bytes".to_owned(),
            ));
        }
        let slot = self.slots.entry(universe).or_default();
        slot.active = None;
        slot.revocation_reason = Some(reason.to_owned());
        Ok(())
    }

    /// Evaluates whether `view` is still the exact active snapshot in this catalog, returning a
    /// non-collapsed [`SnapshotFreshness`] classification.
    #[must_use]
    pub fn check_freshness(&self, view: &GraphSnapshotView) -> SnapshotFreshness {
        let Some(slot) = self.slots.get(&view.universe()) else {
            return SnapshotFreshness::Invalidated {
                reason: SnapshotInvalidationReason::ExplicitRevocation {
                    reason: "universe_not_registered_in_catalog".to_owned(),
                },
                current_view_generation: 0,
                current_projection_digest: None,
            };
        };
        let Some(active) = &slot.active else {
            return SnapshotFreshness::Invalidated {
                reason: SnapshotInvalidationReason::ExplicitRevocation {
                    reason: slot
                        .revocation_reason
                        .clone()
                        .unwrap_or_else(|| "universe_revoked".to_owned()),
                },
                current_view_generation: 0,
                current_projection_digest: None,
            };
        };
        if active.view_generation == view.view_generation
            && active.generation() == view.generation()
            && active.scope_fingerprint == view.scope_fingerprint
            && active.shares_backing_projection(view)
        {
            return SnapshotFreshness::Current;
        }
        let old_g = view.generation();
        let new_g = active.generation();
        let reason = if old_g.privacy_epoch != new_g.privacy_epoch {
            SnapshotInvalidationReason::PrivacyEpochChanged {
                old_epoch: old_g.privacy_epoch,
                new_epoch: new_g.privacy_epoch,
            }
        } else if old_g.authority_generation != new_g.authority_generation {
            SnapshotInvalidationReason::AuthorityGenerationChanged {
                old_generation: old_g.authority_generation,
                new_generation: new_g.authority_generation,
            }
        } else if view.anchor().site_lineage != active.anchor().site_lineage {
            SnapshotInvalidationReason::LineageOrHistoryDiverged
        } else if old_g.anchor_sequence != new_g.anchor_sequence {
            SnapshotInvalidationReason::AnchorAdvanced {
                old_sequence: old_g.anchor_sequence,
                new_sequence: new_g.anchor_sequence,
            }
        } else if view.history_root() != active.history_root() {
            SnapshotInvalidationReason::LineageOrHistoryDiverged
        } else {
            SnapshotInvalidationReason::ProjectionReplaced
        };
        SnapshotFreshness::Invalidated {
            reason,
            current_view_generation: active.view_generation,
            current_projection_digest: Some(new_g.projection_digest),
        }
    }

    /// Fails closed with [`SnapshotViewError::ViewInvalidated`] if `view` is stale or if
    /// `authority` has drifted/revoked.
    pub fn require_current(
        &self,
        view: &GraphSnapshotView,
        authority: &ProjectionAuthorityScope,
    ) -> Result<(), SnapshotViewError> {
        validate_authority_for_universe(authority, view.universe())?;
        let v_gen = view.generation();
        if v_gen.authority_generation != authority.authority_generation {
            return Err(SnapshotViewError::ViewInvalidated {
                reason: SnapshotInvalidationReason::AuthorityGenerationChanged {
                    old_generation: v_gen.authority_generation,
                    new_generation: authority.authority_generation,
                },
            });
        }
        if v_gen.privacy_epoch != authority.privacy_epoch {
            return Err(SnapshotViewError::ViewInvalidated {
                reason: SnapshotInvalidationReason::PrivacyEpochChanged {
                    old_epoch: v_gen.privacy_epoch,
                    new_epoch: authority.privacy_epoch,
                },
            });
        }
        if view.scope_fingerprint != authority_scope_fingerprint(authority)? {
            return Err(SnapshotViewError::AuthorityMismatch(
                "caller plane or redaction scope differs from snapshot view scope".to_owned(),
            ));
        }
        match self.check_freshness(view) {
            SnapshotFreshness::Current => Ok(()),
            SnapshotFreshness::Invalidated { reason, .. } => {
                Err(SnapshotViewError::ViewInvalidated { reason })
            }
        }
    }

    /// Returns bounded publication receipt history for `universe` in oldest-to-newest order.
    #[must_use]
    pub fn history_for(&self, universe: GraphUniverse) -> Vec<SnapshotPublicationReceipt> {
        self.slots
            .get(&universe)
            .map(|s| s.history.iter().cloned().collect())
            .unwrap_or_default()
    }
}

fn authority_scope_fingerprint(
    authority: &ProjectionAuthorityScope,
) -> Result<ContentDigest, SnapshotViewError> {
    let mut enc = CanonicalEncoder::new();
    enc.text("fss.graph.snapshot_authority_scope.v1");
    enc.u64(authority.authority_generation);
    enc.u64(authority.privacy_epoch);
    enc.u64(authority.allowed_planes.len() as u64);
    for plane in &authority.allowed_planes {
        plane.encode_canonical(&mut enc);
    }
    enc.u64(authority.redacted_node_ids.len() as u64);
    for id in &authority.redacted_node_ids {
        enc.text(id);
    }
    let bytes = enc
        .finish_checked()
        .map_err(|e| SnapshotViewError::Encoding(e.to_string()))?;
    Ok(ContentDigest::sha256(&bytes))
}

fn validate_authority_for_universe(
    authority: &ProjectionAuthorityScope,
    universe: GraphUniverse,
) -> Result<(), SnapshotViewError> {
    if !authority.capability_active {
        return Err(SnapshotViewError::Projection(
            ProjectionError::AuthorityRevoked("graph snapshot capability revoked".to_owned()),
        ));
    }
    if !authority.privacy_active {
        return Err(SnapshotViewError::Projection(
            ProjectionError::AuthorityRevoked("graph snapshot privacy revoked".to_owned()),
        ));
    }
    if authority.authority_generation != authority.expected_authority_generation {
        return Err(SnapshotViewError::Projection(
            ProjectionError::StaleAuthorityGeneration {
                expected: authority.expected_authority_generation,
                observed: authority.authority_generation,
            },
        ));
    }
    if !authority.allowed_universes.contains(&universe) {
        return Err(SnapshotViewError::Projection(
            ProjectionError::AuthorityRevoked(format!(
                "graph universe '{}' not authorized",
                universe.as_str()
            )),
        ));
    }
    Ok(())
}

fn parse_universe(raw: &str) -> Result<GraphUniverse, SnapshotViewError> {
    match raw {
        "G_phys" => Ok(GraphUniverse::GPhys),
        "H_vis" => Ok(GraphUniverse::HVis),
        "G_sensor" => Ok(GraphUniverse::GSensor),
        "G_time" => Ok(GraphUniverse::GTime),
        "G_assoc" => Ok(GraphUniverse::GAssoc),
        "G_evidence" => Ok(GraphUniverse::GEvidence),
        "G_effect" => Ok(GraphUniverse::GEffect),
        "G_object" => Ok(GraphUniverse::GObject),
        "G_auth" => Ok(GraphUniverse::GAuth),
        "G_memory" => Ok(GraphUniverse::GMemory),
        "G_agent" => Ok(GraphUniverse::GAgent),
        "G_world" => Ok(GraphUniverse::GWorld),
        other => Err(SnapshotViewError::MalformedWire(format!(
            "unknown graph universe '{other}'"
        ))),
    }
}
