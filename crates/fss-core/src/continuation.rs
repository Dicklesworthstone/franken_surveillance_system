//! Exact content-bound continuation cursors and deterministic bounded streams.

use core::fmt;

use crate::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, ContractBasis, ContractError, LedgerAnchor,
    RecoveryClass, SessionId, TimestampNs,
};

/// Semantic stream resumed by a continuation cursor.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ContinuationScope {
    /// Optional detail omitted from a semantic context pack.
    ContextExpansion,
    /// Detail backing one meaningful-delta pulse.
    MeaningfulDelta,
    /// A long-lived mission follow stream.
    FollowStream,
    /// Child roots required to hydrate a handoff.
    HandoffHydration,
    /// A bounded investigation-result stream.
    Investigation,
    /// Progressive evidence levels for one immutable semantic handle.
    EvidenceHydration,
}

impl ContinuationScope {
    /// Returns the stable schema spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContextExpansion => "context_expansion",
            Self::MeaningfulDelta => "meaningful_delta",
            Self::FollowStream => "follow_stream",
            Self::HandoffHydration => "handoff_hydration",
            Self::Investigation => "investigation",
            Self::EvidenceHydration => "evidence_hydration",
        }
    }
}

impl CanonicalEncode for ContinuationScope {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.text(self.as_str());
    }
}

/// Stable continuation failures with explicit retry/rebase guidance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ContinuationError {
    /// Shared semantic contract failure.
    Contract(ContractError),
    /// The cursor expired and must be rebased from current authority.
    Expired,
    /// The cursor belongs to another stream, session, view, or source root.
    WrongStream,
    /// Resume position or anchor did not advance monotonically.
    NonMonotone,
    /// Resume position exceeds the immutable stream bound.
    OutOfRange,
    /// The wake contract admits zero entries: a follow read must always be
    /// bounded by at least one entry (AOP-004).
    UnboundedWake,
    /// The wake deadline lies beyond the cursor expiry: the read would outlive
    /// the cursor's validated lifetime and must be rebased first (AOP-004).
    WakeBeyondExpiry,
}

impl ContinuationError {
    /// Returns a stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Contract(error) => error.code(),
            Self::Expired => "continuation_expired",
            Self::WrongStream => "continuation_wrong_stream",
            Self::NonMonotone => "continuation_non_monotone",
            Self::OutOfRange => "continuation_out_of_range",
            Self::UnboundedWake => "continuation_unbounded_wake",
            Self::WakeBeyondExpiry => "continuation_wake_beyond_expiry",
        }
    }

    /// Returns deterministic recovery guidance.
    #[must_use]
    pub const fn recovery(&self) -> RecoveryClass {
        match self {
            Self::Contract(ContractError::StaleAnchor) | Self::Expired | Self::WrongStream => {
                RecoveryClass::RebaseRequired
            }
            Self::Contract(ContractError::DigestMismatch) => RecoveryClass::RebaseRequired,
            Self::Contract(_) | Self::NonMonotone | Self::OutOfRange => {
                RecoveryClass::NeverUnchanged
            }
            Self::UnboundedWake | Self::WakeBeyondExpiry => RecoveryClass::RebaseRequired,
        }
    }
}

impl fmt::Display for ContinuationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}
impl std::error::Error for ContinuationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Contract(error) => Some(error),
            Self::Expired
            | Self::WrongStream
            | Self::NonMonotone
            | Self::OutOfRange
            | Self::UnboundedWake
            | Self::WakeBeyondExpiry => None,
        }
    }
}

impl From<ContractError> for ContinuationError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

/// Exact immutable cursor naming the next unread position of one source-rooted stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationCursor {
    /// Stable token form, derived from the complete cursor body.
    pub cursor_id: String,
    /// Semantic stream class.
    pub scope: ContinuationScope,
    /// Stable stream identity.
    pub stream_id: String,
    /// Exact semantic contract universe.
    pub contract_basis: ContractBasis,
    /// Owning session.
    pub session_id: SessionId,
    /// Registered view identity.
    pub view_id: String,
    /// Authority anchor at stream creation.
    pub basis_anchor: LedgerAnchor,
    /// Authority anchor through which this cursor is known complete.
    pub resume_anchor: LedgerAnchor,
    /// Digest of the complete immutable ordered stream.
    pub source_digest: ContentDigest,
    /// Zero-based next unread entry position.
    pub position: u64,
    /// Exclusive immutable upper bound.
    pub upper_bound: u64,
    /// Selection/comparison witness binding cursor semantics.
    pub selection_witness: ContentDigest,
    /// Digest of the immediate predecessor cursor, when advanced.
    pub predecessor_digest: Option<ContentDigest>,
    /// Deterministic issue time.
    pub issued_at: TimestampNs,
    /// Exclusive expiry time at which rebasing becomes required.
    pub expires_at: TimestampNs,
    /// Digest of the complete cursor body.
    pub cursor_digest: ContentDigest,
}

/// Parameters for publishing a `ContinuationCursor`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationCursorPublishParams {
    /// Scope classification.
    pub scope: ContinuationScope,
    /// Identifier of the underlying logical stream.
    pub stream_id: String,
    /// Governing contract basis.
    pub contract_basis: ContractBasis,
    /// Client session identity.
    pub session_id: SessionId,
    /// View projection identity.
    pub view_id: String,
    /// Genesis/basis anchor.
    pub basis_anchor: LedgerAnchor,
    /// Anchor from which iteration should resume.
    pub resume_anchor: LedgerAnchor,
    /// Digest of the complete immutable ordered stream.
    pub source_digest: ContentDigest,
    /// Zero-based next unread entry position.
    pub position: u64,
    /// Exclusive immutable upper bound.
    pub upper_bound: u64,
    /// Selection/comparison witness binding cursor semantics.
    pub selection_witness: ContentDigest,
    /// Digest of the immediate predecessor cursor, when advanced.
    pub predecessor_digest: Option<ContentDigest>,
    /// Deterministic issue time.
    pub issued_at: TimestampNs,
    /// Exclusive expiry time at which rebasing becomes required.
    pub expires_at: TimestampNs,
}

impl ContinuationCursor {
    /// Publishes an exact cursor after validating all monotonic bounds.
    pub fn publish(params: ContinuationCursorPublishParams) -> Result<Self, ContinuationError> {
        let mut cursor = Self {
            cursor_id: String::new(),
            scope: params.scope,
            stream_id: params.stream_id,
            contract_basis: params.contract_basis,
            session_id: params.session_id,
            view_id: params.view_id,
            basis_anchor: params.basis_anchor,
            resume_anchor: params.resume_anchor,
            source_digest: params.source_digest,
            position: params.position,
            upper_bound: params.upper_bound,
            selection_witness: params.selection_witness,
            predecessor_digest: params.predecessor_digest,
            issued_at: params.issued_at,
            expires_at: params.expires_at,
            cursor_digest: ContentDigest::sha256(b"unpublished-continuation"),
        };
        cursor.validate_body()?;
        cursor.cursor_digest = cursor.computed_digest();
        cursor.cursor_id = format!("continuation:{}", cursor.cursor_digest);
        Ok(cursor)
    }

    /// Recomputes the body digest with identity fields omitted.
    #[must_use]
    pub fn computed_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        self.encode_body(&mut encoder);
        ContentDigest::sha256(&encoder.finish())
    }

    /// Verifies content identity, monotonic bounds, and expiry at a supplied time.
    pub fn validate_at(&self, now: TimestampNs) -> Result<(), ContinuationError> {
        self.validate_body()?;
        if self.cursor_digest != self.computed_digest()
            || self.cursor_id != format!("continuation:{}", self.cursor_digest)
        {
            return Err(ContractError::DigestMismatch.into());
        }
        if now < self.issued_at {
            return Err(ContractError::InvertedTimeInterval.into());
        }
        if now >= self.expires_at {
            return Err(ContinuationError::Expired);
        }
        Ok(())
    }

    /// Returns the stable token carried by response and delta envelopes.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.cursor_id
    }

    /// Returns true when the cursor has consumed the complete bounded stream.
    #[must_use]
    pub const fn is_exhausted(&self) -> bool {
        self.position == self.upper_bound
    }

    /// Advances within the same immutable stream while linking the predecessor cursor.
    pub fn advance(
        &self,
        new_position: u64,
        new_resume_anchor: LedgerAnchor,
        selection_witness: ContentDigest,
        issued_at: TimestampNs,
        expires_at: TimestampNs,
    ) -> Result<Self, ContinuationError> {
        self.validate_at(issued_at)?;
        if new_resume_anchor.site_lineage != self.resume_anchor.site_lineage
            || new_resume_anchor.ledger_epoch != self.resume_anchor.ledger_epoch
            || new_position > self.upper_bound
            || new_position < self.position
            || expires_at > self.expires_at
            || new_resume_anchor.commit_sequence < self.resume_anchor.commit_sequence
            || new_resume_anchor.adapter_registry_epoch < self.resume_anchor.adapter_registry_epoch
            || new_resume_anchor.schema_epoch < self.resume_anchor.schema_epoch
            || new_resume_anchor.policy_epoch < self.resume_anchor.policy_epoch
            || new_resume_anchor.privacy_epoch < self.resume_anchor.privacy_epoch
            || (new_resume_anchor.commit_sequence == self.resume_anchor.commit_sequence
                && (new_resume_anchor != self.resume_anchor || new_position == self.position))
        {
            return Err(if new_position > self.upper_bound {
                ContinuationError::OutOfRange
            } else {
                ContinuationError::NonMonotone
            });
        }
        Self::publish(ContinuationCursorPublishParams {
            scope: self.scope,
            stream_id: self.stream_id.clone(),
            contract_basis: self.contract_basis.clone(),
            session_id: self.session_id.clone(),
            view_id: self.view_id.clone(),
            basis_anchor: self.basis_anchor.clone(),
            resume_anchor: new_resume_anchor,
            source_digest: self.source_digest,
            position: new_position,
            upper_bound: self.upper_bound,
            selection_witness,
            predecessor_digest: Some(self.cursor_digest),
            issued_at,
            expires_at,
        })
    }

    fn validate_body(&self) -> Result<(), ContinuationError> {
        if self.basis_anchor.state_root.is_laboratory()
            || self.resume_anchor.state_root.is_laboratory()
            || self.source_digest.is_laboratory()
            || self.selection_witness.is_laboratory()
            || self
                .predecessor_digest
                .is_some_and(ContentDigest::is_laboratory)
        {
            return Err(ContractError::InvalidDigest.into());
        }
        if self.stream_id.is_empty()
            || self.view_id.is_empty()
            || self.contract_basis.semantic_protocol != "fss/1"
            || self.position > self.upper_bound
            || self.basis_anchor.site_lineage != self.resume_anchor.site_lineage
            || self.basis_anchor.ledger_epoch != self.resume_anchor.ledger_epoch
            || self.resume_anchor.commit_sequence < self.basis_anchor.commit_sequence
            || self.resume_anchor.adapter_registry_epoch < self.basis_anchor.adapter_registry_epoch
            || self.resume_anchor.schema_epoch < self.basis_anchor.schema_epoch
            || self.resume_anchor.policy_epoch < self.basis_anchor.policy_epoch
            || self.resume_anchor.privacy_epoch < self.basis_anchor.privacy_epoch
            || (self.resume_anchor.commit_sequence == self.basis_anchor.commit_sequence
                && self.resume_anchor != self.basis_anchor)
            || self.expires_at <= self.issued_at
        {
            return Err(ContractError::InvalidAnchorSuccessor.into());
        }
        Ok(())
    }

    fn encode_body(&self, encoder: &mut CanonicalEncoder) {
        encoder.text("fss.agent_continuation_cursor.v1");
        self.scope.encode_canonical(encoder);
        encoder.text(&self.stream_id);
        self.contract_basis.encode_canonical(encoder);
        self.session_id.encode_canonical(encoder);
        encoder.text(&self.view_id);
        self.basis_anchor.encode_canonical(encoder);
        self.resume_anchor.encode_canonical(encoder);
        encoder.digest(self.source_digest);
        encoder.u64(self.position);
        encoder.u64(self.upper_bound);
        encoder.digest(self.selection_witness);
        match self.predecessor_digest {
            Some(value) => {
                encoder.bool(true);
                encoder.digest(value);
            }
            None => encoder.bool(false),
        }
        self.issued_at.encode_canonical(encoder);
        self.expires_at.encode_canonical(encoder);
    }
}

impl CanonicalEncode for ContinuationCursor {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        self.encode_body(encoder);
        encoder.digest(self.cursor_digest);
    }
}

/// One immutable item in a continuation stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationEntry {
    /// Contiguous zero-based sequence.
    pub sequence: u64,
    /// Stable semantic class.
    pub class: String,
    /// Digest of the immutable payload or referenced semantic object.
    pub payload_digest: ContentDigest,
    /// Whether omission would violate a hard safety or correctness clamp.
    pub critical: bool,
}

impl ContinuationEntry {
    /// Constructs one bounded stream entry.
    pub fn new(
        sequence: u64,
        class: impl Into<String>,
        payload_digest: ContentDigest,
        critical: bool,
    ) -> Result<Self, ContinuationError> {
        let entry = Self {
            sequence,
            class: class.into(),
            payload_digest,
            critical,
        };
        if entry.class.is_empty() {
            return Err(ContractError::EvidenceRequired.into());
        }
        Ok(entry)
    }
}

impl CanonicalEncode for ContinuationEntry {
    fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.u64(self.sequence);
        encoder.text(&self.class);
        encoder.digest(self.payload_digest);
        encoder.bool(self.critical);
    }
}

/// Immutable deterministic stream serving exact bounded pages by cursor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationStream {
    /// Stable stream identity.
    pub stream_id: String,
    /// Semantic stream class.
    pub scope: ContinuationScope,
    /// Exact semantic contract universe.
    pub contract_basis: ContractBasis,
    /// Owning session.
    pub session_id: SessionId,
    /// Registered view identity.
    pub view_id: String,
    /// Authority anchor at stream creation.
    pub anchor: LedgerAnchor,
    /// Canonically ordered immutable entries.
    pub entries: Vec<ContinuationEntry>,
    /// Maximum entries returned per page.
    pub page_size: u32,
    /// Selection/comparison witness for the complete stream.
    pub selection_witness: ContentDigest,
    /// Issue time shared by every deterministic page cursor.
    pub issued_at: TimestampNs,
    /// Stream expiry.
    pub expires_at: TimestampNs,
    /// Digest of the complete immutable ordered stream.
    pub source_digest: ContentDigest,
}

/// Parameters for publishing a bounded immutable `ContinuationStream`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationStreamPublishParams {
    /// Identifier of the underlying logical stream.
    pub stream_id: String,
    /// Scope classification.
    pub scope: ContinuationScope,
    /// Governing contract basis.
    pub contract_basis: ContractBasis,
    /// Client session identity.
    pub session_id: SessionId,
    /// View projection identity.
    pub view_id: String,
    /// Ledger authority anchor.
    pub anchor: LedgerAnchor,
    /// Ordered contiguous stream entries.
    pub entries: Vec<ContinuationEntry>,
    /// Maximum entries returned per page.
    pub page_size: u32,
    /// Selection/comparison witness for the complete stream.
    pub selection_witness: ContentDigest,
    /// Issue time shared by every deterministic page cursor.
    pub issued_at: TimestampNs,
    /// Stream expiry.
    pub expires_at: TimestampNs,
}

impl ContinuationStream {
    /// Publishes a bounded immutable stream after sorting and validating contiguous entries.
    pub fn publish(mut params: ContinuationStreamPublishParams) -> Result<Self, ContinuationError> {
        params.entries.sort_by_key(|entry| entry.sequence);
        for (index, entry) in params.entries.iter().enumerate() {
            if entry.sequence != index as u64 {
                return Err(ContractError::NonCanonicalOrdering.into());
            }
        }
        let mut stream = Self {
            stream_id: params.stream_id,
            scope: params.scope,
            contract_basis: params.contract_basis,
            session_id: params.session_id,
            view_id: params.view_id,
            anchor: params.anchor,
            entries: params.entries,
            page_size: params.page_size,
            selection_witness: params.selection_witness,
            issued_at: params.issued_at,
            expires_at: params.expires_at,
            source_digest: ContentDigest::sha256(b"unpublished-continuation-stream"),
        };
        stream.validate_body()?;
        stream.source_digest = stream.computed_source_digest();
        Ok(stream)
    }

    /// Returns the exact initial cursor.
    pub fn initial_cursor(&self) -> Result<ContinuationCursor, ContinuationError> {
        self.verify()?;
        ContinuationCursor::publish(ContinuationCursorPublishParams {
            scope: self.scope,
            stream_id: self.stream_id.clone(),
            contract_basis: self.contract_basis.clone(),
            session_id: self.session_id.clone(),
            view_id: self.view_id.clone(),
            basis_anchor: self.anchor.clone(),
            resume_anchor: self.anchor.clone(),
            source_digest: self.source_digest,
            position: 0,
            upper_bound: self.entries.len() as u64,
            selection_witness: self.selection_witness,
            predecessor_digest: None,
            issued_at: self.issued_at,
            expires_at: self.expires_at,
        })
    }

    /// Resolves an exact token previously emitted at a page boundary in this stream.
    ///
    /// The complete stream is verified once. Reconstructing the predecessor chain then
    /// requires only cursor-sized work per preceding page: it does not materialize or
    /// repeatedly hash earlier result pages. The returned cursor is identical to the one
    /// obtained by repeated [`Self::read_page`] calls, including its predecessor digest.
    /// Arbitrary offsets, terminal positions without an emitted cursor, foreign tokens,
    /// and expired streams are refused.
    pub fn cursor_for_token(
        &self,
        token: &str,
        now: TimestampNs,
    ) -> Result<ContinuationCursor, ContinuationError> {
        let mut cursor = self.initial_cursor()?;
        cursor.validate_at(now)?;
        loop {
            if cursor.token() == token {
                return Ok(cursor);
            }
            let next = cursor.position.saturating_add(u64::from(self.page_size));
            if next >= cursor.upper_bound {
                return Err(ContinuationError::WrongStream);
            }
            cursor = cursor.advance(
                next,
                self.anchor.clone(),
                self.selection_witness,
                self.issued_at,
                self.expires_at,
            )?;
        }
    }

    /// Reads one deterministic page and returns the exact next cursor when entries remain.
    pub fn read_page(
        &self,
        cursor: &ContinuationCursor,
        now: TimestampNs,
    ) -> Result<ContinuationPage, ContinuationError> {
        self.verify()?;
        cursor.validate_at(now)?;
        if cursor.scope != self.scope
            || cursor.stream_id != self.stream_id
            || cursor.contract_basis != self.contract_basis
            || cursor.session_id != self.session_id
            || cursor.view_id != self.view_id
            || cursor.basis_anchor != self.anchor
            || cursor.resume_anchor != self.anchor
            || cursor.source_digest != self.source_digest
            || cursor.upper_bound != self.entries.len() as u64
            || cursor.selection_witness != self.selection_witness
            || cursor.issued_at != self.issued_at
            || cursor.expires_at != self.expires_at
        {
            return Err(ContinuationError::WrongStream);
        }
        let start = usize::try_from(cursor.position).map_err(|_| ContinuationError::OutOfRange)?;
        if start > self.entries.len() {
            return Err(ContinuationError::OutOfRange);
        }
        let end = start
            .saturating_add(self.page_size as usize)
            .min(self.entries.len());
        let entries = self.entries[start..end].to_vec();
        let next_cursor = if end < self.entries.len() {
            Some(cursor.advance(
                end as u64,
                self.anchor.clone(),
                self.selection_witness,
                self.issued_at,
                self.expires_at,
            )?)
        } else {
            None
        };
        let mut page = ContinuationPage {
            stream_id: self.stream_id.clone(),
            cursor_digest: cursor.cursor_digest,
            entries,
            next_cursor,
            page_digest: ContentDigest::sha256(b"unpublished-continuation-page"),
        };
        page.page_digest = page.computed_digest();
        Ok(page)
    }

    /// Recomputes the immutable stream root.
    #[must_use]
    pub fn computed_source_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.continuation_stream.v1");
        encoder.text(&self.stream_id);
        self.scope.encode_canonical(&mut encoder);
        self.contract_basis.encode_canonical(&mut encoder);
        self.session_id.encode_canonical(&mut encoder);
        encoder.text(&self.view_id);
        self.anchor.encode_canonical(&mut encoder);
        encoder.u64(self.entries.len() as u64);
        for entry in &self.entries {
            entry.encode_canonical(&mut encoder);
        }
        encoder.u32(self.page_size);
        encoder.digest(self.selection_witness);
        self.issued_at.encode_canonical(&mut encoder);
        self.expires_at.encode_canonical(&mut encoder);
        ContentDigest::sha256(&encoder.finish())
    }

    /// Verifies the complete immutable stream root and bounds.
    pub fn verify(&self) -> Result<(), ContinuationError> {
        self.validate_body()?;
        if self.source_digest != self.computed_source_digest() {
            return Err(ContractError::DigestMismatch.into());
        }
        Ok(())
    }

    fn validate_body(&self) -> Result<(), ContinuationError> {
        if self.anchor.state_root.is_laboratory()
            || self.selection_witness.is_laboratory()
            || self
                .entries
                .iter()
                .any(|entry| entry.payload_digest.is_laboratory())
        {
            return Err(ContractError::InvalidDigest.into());
        }
        if self.stream_id.is_empty()
            || self.view_id.is_empty()
            || self.contract_basis.semantic_protocol != "fss/1"
            || self.page_size == 0
            || self.expires_at <= self.issued_at
        {
            return Err(ContractError::EvidenceRequired.into());
        }
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.sequence != index as u64 || entry.class.is_empty() {
                return Err(ContractError::NonCanonicalOrdering.into());
            }
        }
        Ok(())
    }
}

/// One exact deterministic page produced from a continuation cursor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContinuationPage {
    /// Stable stream identity.
    pub stream_id: String,
    /// Cursor consumed to produce this page.
    pub cursor_digest: ContentDigest,
    /// Contiguous entries returned.
    pub entries: Vec<ContinuationEntry>,
    /// Exact next cursor, absent at end of stream.
    pub next_cursor: Option<ContinuationCursor>,
    /// Digest of the complete page.
    pub page_digest: ContentDigest,
}

impl ContinuationPage {
    /// Recomputes the page digest with the digest field omitted.
    #[must_use]
    pub fn computed_digest(&self) -> ContentDigest {
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.continuation_page.v1");
        encoder.text(&self.stream_id);
        encoder.digest(self.cursor_digest);
        encoder.u64(self.entries.len() as u64);
        for entry in &self.entries {
            entry.encode_canonical(&mut encoder);
        }
        match &self.next_cursor {
            Some(cursor) => {
                encoder.bool(true);
                cursor.encode_canonical(&mut encoder);
            }
            None => encoder.bool(false),
        }
        ContentDigest::sha256(&encoder.finish())
    }

    /// Verifies page identity.
    pub fn verify(&self) -> Result<(), ContinuationError> {
        if self.stream_id.is_empty() || self.page_digest != self.computed_digest() {
            return Err(ContractError::DigestMismatch.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ContractBasisRegistryBytes;

    fn basis() -> ContractBasis {
        ContractBasis::from_registry_bytes(ContractBasisRegistryBytes::new(
            b"schemas",
            b"operations",
            b"views",
            b"capabilities",
            b"errors",
            b"costs",
            "fss:test",
        ))
    }

    fn stream() -> Result<ContinuationStream, ContinuationError> {
        ContinuationStream::publish(ContinuationStreamPublishParams {
            stream_id: "stream:test".to_owned(),
            scope: ContinuationScope::MeaningfulDelta,
            contract_basis: basis(),
            session_id: SessionId::parse("session:test")?,
            view_id: "AVIEW-001".to_owned(),
            anchor: LedgerAnchor::genesis("site:test"),
            entries: vec![
                ContinuationEntry::new(0, "first", ContentDigest::sha256(b"first"), true)?,
                ContinuationEntry::new(1, "second", ContentDigest::sha256(b"second"), false)?,
                ContinuationEntry::new(2, "third", ContentDigest::sha256(b"third"), false)?,
            ],
            page_size: 2,
            selection_witness: ContentDigest::sha256(b"selection"),
            issued_at: TimestampNs(10),
            expires_at: TimestampNs(100),
        })
    }

    #[test]
    fn replaying_the_same_cursor_returns_the_same_page() -> Result<(), ContinuationError> {
        let stream = stream()?;
        let cursor = stream.initial_cursor()?;
        let first = stream.read_page(&cursor, TimestampNs(20))?;
        let replay = stream.read_page(&cursor, TimestampNs(20))?;
        assert_eq!(first, replay);
        assert_eq!(first.entries.len(), 2);
        let next = first
            .next_cursor
            .clone()
            .ok_or(ContinuationError::OutOfRange)?;
        assert_eq!(next.predecessor_digest, Some(cursor.cursor_digest));
        let terminal = stream.read_page(&next, TimestampNs(20))?;
        assert_eq!(terminal.entries.len(), 1);
        assert!(terminal.next_cursor.is_none());
        first.verify()?;
        terminal.verify()
    }

    #[test]
    fn tampering_and_cross_stream_reuse_fail_closed() -> Result<(), ContinuationError> {
        let stream = stream()?;
        let mut cursor = stream.initial_cursor()?;
        cursor.position = 1;
        assert!(matches!(
            stream.read_page(&cursor, TimestampNs(20)),
            Err(ContinuationError::Contract(ContractError::DigestMismatch))
        ));

        let other = ContinuationStream::publish(ContinuationStreamPublishParams {
            stream_id: "stream:other".to_owned(),
            scope: ContinuationScope::MeaningfulDelta,
            contract_basis: basis(),
            session_id: SessionId::parse("session:test")?,
            view_id: "AVIEW-001".to_owned(),
            anchor: LedgerAnchor::genesis("site:test"),
            entries: Vec::new(),
            page_size: 1,
            selection_witness: ContentDigest::sha256(b"selection"),
            issued_at: TimestampNs(10),
            expires_at: TimestampNs(100),
        })?;
        let valid = stream.initial_cursor()?;
        assert_eq!(
            other.read_page(&valid, TimestampNs(20)),
            Err(ContinuationError::WrongStream)
        );
        Ok(())
    }

    #[test]
    fn expiry_and_nonmonotone_advance_require_rebase() -> Result<(), ContinuationError> {
        let stream = stream()?;
        let cursor = stream.initial_cursor()?;
        assert_eq!(
            stream.read_page(&cursor, TimestampNs(101)),
            Err(ContinuationError::Expired)
        );
        assert_eq!(
            cursor.advance(
                0,
                cursor.resume_anchor.clone(),
                cursor.selection_witness,
                TimestampNs(20),
                TimestampNs(100),
            ),
            Err(ContinuationError::NonMonotone)
        );
        assert_eq!(
            ContinuationError::Expired.recovery(),
            RecoveryClass::RebaseRequired
        );
        Ok(())
    }

    #[test]
    fn source_mutation_cannot_be_hidden_behind_an_old_root() -> Result<(), ContinuationError> {
        let mut stream = stream()?;
        let cursor = stream.initial_cursor()?;
        stream.entries[0].payload_digest = ContentDigest::sha256(b"substituted");
        assert_eq!(
            stream.cursor_for_token(cursor.token(), TimestampNs(20)),
            Err(ContinuationError::Contract(ContractError::DigestMismatch))
        );
        assert_eq!(
            stream.initial_cursor(),
            Err(ContinuationError::Contract(ContractError::DigestMismatch))
        );
        assert_eq!(
            stream.read_page(&cursor, TimestampNs(20)),
            Err(ContinuationError::Contract(ContractError::DigestMismatch))
        );
        Ok(())
    }

    #[test]
    fn expiry_is_exclusive_and_cannot_be_extended() -> Result<(), ContinuationError> {
        let stream = stream()?;
        let cursor = stream.initial_cursor()?;
        assert_eq!(
            cursor.validate_at(TimestampNs(100)),
            Err(ContinuationError::Expired)
        );
        assert_eq!(
            cursor.advance(
                1,
                cursor.resume_anchor.clone(),
                cursor.selection_witness,
                TimestampNs(20),
                TimestampNs(101),
            ),
            Err(ContinuationError::NonMonotone)
        );
        let mut forged = cursor;
        forged.expires_at = TimestampNs(200);
        forged.cursor_digest = forged.computed_digest();
        forged.cursor_id = format!("continuation:{}", forged.cursor_digest);
        assert_eq!(
            stream.read_page(&forged, TimestampNs(101)),
            Err(ContinuationError::WrongStream)
        );
        Ok(())
    }

    #[test]
    fn advancing_authority_cannot_rewind_position() -> Result<(), ContinuationError> {
        let stream = stream()?;
        let initial = stream.initial_cursor()?;
        let cursor = initial.advance(
            2,
            initial.resume_anchor.clone(),
            initial.selection_witness,
            TimestampNs(20),
            TimestampNs(100),
        )?;
        let mut later_anchor = cursor.resume_anchor.clone();
        later_anchor.commit_sequence += 1;
        assert_eq!(
            cursor.advance(
                1,
                later_anchor,
                cursor.selection_witness,
                TimestampNs(30),
                TimestampNs(100),
            ),
            Err(ContinuationError::NonMonotone)
        );
        Ok(())
    }

    #[test]
    fn token_resolution_matches_native_pages_and_predecessors() -> Result<(), ContinuationError> {
        for count in [0_u64, 1, 129, 257] {
            for page_size in [1_u32, 7, 32, u32::MAX] {
                let mut stream = stream()?;
                stream.entries = (0..count)
                    .map(|index| {
                        ContinuationEntry::new(
                            index,
                            "event_revision",
                            ContentDigest::sha256(&index.to_le_bytes()),
                            true,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                stream.page_size = page_size;
                stream.source_digest = stream.computed_source_digest();
                let mut cursor = stream.initial_cursor()?;
                loop {
                    let resolved = stream.cursor_for_token(cursor.token(), TimestampNs(20))?;
                    assert_eq!(resolved, cursor);
                    let expected = stream.read_page(&cursor, TimestampNs(20))?;
                    assert_eq!(stream.read_page(&resolved, TimestampNs(20))?, expected);
                    match expected.next_cursor {
                        Some(next) => cursor = next,
                        None => break,
                    }
                }
                assert_eq!(
                    stream.cursor_for_token("continuation:not-issued", TimestampNs(20)),
                    Err(ContinuationError::WrongStream)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn token_resolution_refuses_unissued_positions_and_time_changes()
    -> Result<(), ContinuationError> {
        let stream = stream()?;
        let first = stream.initial_cursor()?;
        for position in [1, 3] {
            let unissued = first.advance(
                position,
                stream.anchor.clone(),
                stream.selection_witness,
                stream.issued_at,
                stream.expires_at,
            )?;
            assert_eq!(
                stream.cursor_for_token(unissued.token(), TimestampNs(20)),
                Err(ContinuationError::WrongStream)
            );
        }
        let skipped = first.advance(
            1,
            stream.anchor.clone(),
            stream.selection_witness,
            stream.issued_at,
            stream.expires_at,
        )?;
        let wrong_predecessor = skipped.advance(
            2,
            stream.anchor.clone(),
            stream.selection_witness,
            stream.issued_at,
            stream.expires_at,
        )?;
        assert_eq!(
            stream.cursor_for_token(wrong_predecessor.token(), TimestampNs(20)),
            Err(ContinuationError::WrongStream)
        );
        assert_eq!(
            stream.cursor_for_token(first.token(), TimestampNs(100)),
            Err(ContinuationError::Expired)
        );
        assert_eq!(
            stream.cursor_for_token(first.token(), TimestampNs(9)),
            Err(ContinuationError::Contract(
                ContractError::InvertedTimeInterval
            ))
        );
        let mut changed = stream;
        changed.page_size = 1;
        changed.source_digest = changed.computed_source_digest();
        assert_eq!(
            changed.cursor_for_token(first.token(), TimestampNs(20)),
            Err(ContinuationError::WrongStream)
        );
        Ok(())
    }

    #[test]
    fn hydration_scope_has_its_registered_spelling() {
        assert_eq!(
            ContinuationScope::EvidenceHydration.as_str(),
            "evidence_hydration"
        );
    }
}
