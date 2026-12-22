#![forbid(unsafe_code)]
//! Bounded, inert notification review references from a running daemon.
//!
//! A page retains observations only. Its event and journal commitments grant no evidence
//! access, current-policy validity, delivery permission, or provider outcome claim.

use std::collections::BTreeSet;

use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, ErrorId, EventId, EventState,
};
use fss_runtime::effect_journal::EffectJournalPin;

/// Maximum review entries carried by one local IPC response.
pub const MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES: usize = 256;
/// Maximum retained incident identities in the current bounded outbox contract.
pub const MAX_NOTIFICATION_OUTBOX_TOTAL_ENTRIES: u32 = 4_096;
/// Complete journal bound, including bootstrap and every distinct observation.
pub const MAX_NOTIFICATION_OUTBOX_HISTORY_RECORDS: u64 = 16_384;
/// Maximum byte length of an event identity in notification review messages.
pub const MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES: usize = 128;

/// Exact historical event revision and original canonical commit, without fresh authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationReviewObservation {
    /// Stable incident identity.
    pub event_id: EventId,
    /// Exact observed canonical revision.
    pub event_revision: u64,
    /// Digest of the complete canonical event revision.
    pub event_digest: ContentDigest,
    /// Exact committed policy decision path fingerprint.
    pub decision_fingerprint: ContentDigest,
    /// Lifecycle state of this retained observation.
    pub state: EventState,
    /// Whether the committed reference policy requested PrepareAlert.
    pub prepare_alert: bool,
    /// Original canonical admission sequence for this event revision.
    pub commit_sequence: u64,
    /// History root of the original canonical admission.
    pub history_root: ContentDigest,
    /// State root of the original canonical admission.
    pub state_root: ContentDigest,
}

impl NotificationReviewObservation {
    /// Reports retained eligibility only; dispatch must revalidate current event and policy.
    #[must_use]
    pub fn is_review_required(&self) -> bool {
        self.state == EventState::Corroborated && self.prepare_alert
    }

    /// Checks the bounded representation, without verifying the referenced canonical history.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_event_id(&self.event_id)?;
        if self.event_revision == 0 || self.commit_sequence == 0 {
            return Err(ContractError::InvalidIdentifier);
        }
        for digest in [
            self.event_digest,
            self.decision_fingerprint,
            self.history_root,
            self.state_root,
        ] {
            validate_digest(digest)?;
        }
        Ok(())
    }
}

impl CanonicalEncode for NotificationReviewObservation {
    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        encode_validated(self)
    }

    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.text(self.event_id.as_str());
        e.u64(self.event_revision);
        e.digest(self.event_digest);
        e.digest(self.decision_fingerprint);
        e.tag(self.state.to_u8());
        e.bool(self.prepare_alert);
        e.u64(self.commit_sequence);
        e.digest(self.history_root);
        e.digest(self.state_root);
    }
}

impl CanonicalDecode for NotificationReviewObservation {
    fn decode_canonical(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let value = Self {
            event_id: decode_event_id(d)?,
            event_revision: d.u64()?,
            event_digest: d.digest()?,
            decision_fingerprint: d.digest()?,
            state: EventState::from_u8(d.tag()?).map_err(|_| ContractError::InvalidIdentifier)?,
            prepare_alert: d.bool()?,
            commit_sequence: d.u64()?,
            history_root: d.digest()?,
            state_root: d.digest()?,
        };
        value.validate()?;
        Ok(value)
    }
}

/// Stable incident reference with immutable first eligibility and latest observed progression.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationReviewEntry {
    /// Deployment- and contract-scoped identity, distinct from an effect idempotency key.
    pub candidate_id: ContentDigest,
    /// First qualifying retained observation.
    pub first: NotificationReviewObservation,
    /// Latest retained observation, including a later hold or terminal revision.
    pub latest: NotificationReviewObservation,
    /// Distinct retained revision commitments for this incident.
    pub observed_revisions: u32,
    /// Whether the incident was retained before the current daemon owner opened custody.
    pub recovered: bool,
}

impl NotificationReviewEntry {
    /// Checks ordering and representation without asserting current custody or effect authority.
    pub fn validate(&self) -> Result<(), ContractError> {
        validate_digest(self.candidate_id)?;
        self.first.validate()?;
        self.latest.validate()?;
        if !self.first.is_review_required()
            || self.first.event_id != self.latest.event_id
            || self.observed_revisions == 0
            || u64::from(self.observed_revisions) >= MAX_NOTIFICATION_OUTBOX_HISTORY_RECORDS
            || self.latest.event_revision < self.first.event_revision
        {
            return Err(ContractError::InvalidIdentifier);
        }
        if self.latest.event_revision == self.first.event_revision {
            if self.first != self.latest || self.observed_revisions != 1 {
                return Err(ContractError::InvalidIdentifier);
            }
        } else if self.latest.commit_sequence <= self.first.commit_sequence
            || self.observed_revisions < 2
            || u64::from(self.observed_revisions - 1)
                > self.latest.event_revision - self.first.event_revision
            || u64::from(self.observed_revisions - 1)
                > self.latest.commit_sequence - self.first.commit_sequence
        {
            return Err(ContractError::InvalidIdentifier);
        }
        Ok(())
    }
}

impl CanonicalEncode for NotificationReviewEntry {
    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        encode_validated(self)
    }

    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.digest(self.candidate_id);
        self.first.encode_canonical(e);
        self.latest.encode_canonical(e);
        e.u32(self.observed_revisions);
        e.bool(self.recovered);
    }
}

impl CanonicalDecode for NotificationReviewEntry {
    fn decode_canonical(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let value = Self {
            candidate_id: d.digest()?,
            first: NotificationReviewObservation::decode_canonical(d)?,
            latest: NotificationReviewObservation::decode_canonical(d)?,
            observed_revisions: d.u32()?,
            recovered: d.bool()?,
        };
        value.validate()?;
        Ok(value)
    }
}

/// One event-ID-ordered page from a published immutable review inventory.
///
/// Continue with this page's `head` and `next_cursor`. A changed journal head requires a fresh
/// first page; callers cannot combine rows from different inventory generations. Counts and
/// eligibility describe retained observations, not newly verified evidence or delivery status.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationOutboxPage {
    /// Deployment owning the retained journal.
    pub deployment_id: String,
    /// Exact contract basis of the retained outbox.
    pub contract_basis_digest: ContentDigest,
    /// Complete retained outbox journal generation for this page.
    pub head: EffectJournalPin,
    /// All retained incident identities, including withheld and terminal entries.
    pub total_entries: u32,
    /// All latest retained observations qualifying for review, including other pages.
    pub review_required_entries: u32,
    /// Bounded entries sorted strictly by event identity.
    pub entries: Vec<NotificationReviewEntry>,
    /// Last returned event identity when more rows remain; absent on the final page.
    pub next_cursor: Option<EventId>,
    /// Start sequence of the last fully completed canonical recovery sweep.
    pub scanned_through_sequence: u64,
    /// Whether a canonical recovery sweep remains in progress.
    pub scan_in_progress: bool,
    /// Stable diagnostic for incomplete canonical recovery, separate from retained inventory.
    pub refusal: Option<ErrorId>,
}

impl NotificationOutboxPage {
    /// Checks bounded counts, ordering, and retained-reference consistency only.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.deployment_id.is_empty()
            || self.deployment_id.len() > 256
            || self
                .deployment_id
                .bytes()
                .any(|byte| byte.is_ascii_control())
            || self.total_entries > MAX_NOTIFICATION_OUTBOX_TOTAL_ENTRIES
            || self.entries.len() > MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES
            || self.entries.len() > self.total_entries as usize
            || self.review_required_entries > self.total_entries
            || self
                .refusal
                .as_ref()
                .is_some_and(|id| id.as_str().len() > 128)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        validate_digest(self.contract_basis_digest)?;
        validate_pin(self.head)?;
        if u64::from(self.total_entries) >= self.head.sequence {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut previous = None;
        let mut candidates = BTreeSet::new();
        let mut observations = 0_u64;
        let mut eligible = 0_u32;
        for entry in &self.entries {
            entry.validate()?;
            let id = &entry.latest.event_id;
            if previous.is_some_and(|prior| prior >= id) || !candidates.insert(entry.candidate_id) {
                return Err(ContractError::InvalidIdentifier);
            }
            previous = Some(id);
            observations += u64::from(entry.observed_revisions);
            eligible += u32::from(entry.latest.is_review_required());
        }
        let omitted = u64::from(self.total_entries) - self.entries.len() as u64;
        // Every omitted incident retained at least its first observation. Counts cannot
        // claim review work or journal history unsupported by even that minimum prefix.
        if observations + omitted >= self.head.sequence
            || eligible > self.review_required_entries
            || u64::from(self.review_required_entries) > u64::from(eligible) + omitted
            || (omitted == 0 && observations + 1 != self.head.sequence)
        {
            return Err(ContractError::InvalidIdentifier);
        }
        if let Some(cursor) = &self.next_cursor {
            validate_event_id(cursor)?;
            if previous != Some(cursor) || self.entries.len() >= self.total_entries as usize {
                return Err(ContractError::InvalidIdentifier);
            }
        }
        Ok(())
    }
}

impl CanonicalEncode for NotificationOutboxPage {
    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        encode_validated(self)
    }

    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.text(&self.deployment_id);
        e.digest(self.contract_basis_digest);
        e.u64(self.head.sequence);
        e.digest(self.head.root);
        e.u32(self.total_entries);
        e.u32(self.review_required_entries);
        e.u32(self.entries.len() as u32);
        for entry in &self.entries {
            entry.encode_canonical(e);
        }
        e.bool(self.next_cursor.is_some());
        if let Some(cursor) = &self.next_cursor {
            e.text(cursor.as_str());
        }
        e.u64(self.scanned_through_sequence);
        e.bool(self.scan_in_progress);
        e.bool(self.refusal.is_some());
        if let Some(refusal) = &self.refusal {
            refusal.encode_canonical(e);
        }
    }
}

impl CanonicalDecode for NotificationOutboxPage {
    fn decode_canonical(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let deployment_id = d.text()?;
        if deployment_id.is_empty() || deployment_id.len() > 256 {
            return Err(ContractError::InvalidIdentifier);
        }
        let deployment_id = deployment_id.to_owned();
        let contract_basis_digest = d.digest()?;
        let head = EffectJournalPin {
            sequence: d.u64()?,
            root: d.digest()?,
        };
        let total_entries = d.u32()?;
        let review_required_entries = d.u32()?;
        let count = d.u32()?;
        if total_entries > MAX_NOTIFICATION_OUTBOX_TOTAL_ENTRIES
            || count as usize > MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES
            || count > total_entries
            || review_required_entries > total_entries
        {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut entries = Vec::with_capacity(count as usize);
        for _ in 0..count {
            entries.push(NotificationReviewEntry::decode_canonical(d)?);
        }
        let value = Self {
            deployment_id,
            contract_basis_digest,
            head,
            total_entries,
            review_required_entries,
            entries,
            next_cursor: if d.bool()? {
                Some(decode_event_id(d)?)
            } else {
                None
            },
            scanned_through_sequence: d.u64()?,
            scan_in_progress: d.bool()?,
            refusal: if d.bool()? {
                let id = d.text()?;
                if id.len() > 128 {
                    return Err(ContractError::InvalidIdentifier);
                }
                Some(ErrorId::parse(id)?)
            } else {
                None
            },
        };
        value.validate()?;
        Ok(value)
    }
}

/// The status-authorized subset of one historical standing decision.
/// No rule identity, approval, target, configuration or delivery outcome crosses IPC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NotificationAdmission {
    /// Legacy, scan-only or otherwise unobserved admission.
    Unknown,
    /// Original lookup could not open a snapshot.
    SnapshotUnavailable,
    /// The event was absent in the original snapshot.
    MissingEvent,
    /// A newer revision was already present at evaluation.
    Superseded(u64),
    /// Counts indexed by the append-only disposition tags in the outbox record.
    /// Slot zero counts enqueues. Slots 1 through 15 count the respective holds.
    Evaluated([u8; 16]),
}

impl NotificationAdmission {
    /// Check facts that survive the projection from rule rows to counts.
    /// The disposition indices are the stable standing admission record tags.
    pub fn validate_for(&self, state: EventState, revision: u64) -> Result<(), ContractError> {
        if revision == 0 {
            return Err(ContractError::InvalidIdentifier);
        }
        match self {
            Self::Superseded(newer) if *newer <= revision => Err(ContractError::InvalidIdentifier),
            Self::Evaluated(counts) => {
                let total = counts.iter().copied().map(u16::from).sum::<u16>();
                let terminal = matches!(
                    state,
                    EventState::Resolved
                        | EventState::Rejected
                        | EventState::Indeterminate
                        | EventState::AlertDelivered
                );
                // Evidence is checked once before evaluating any rule. If it
                // fails, every rule reports invalid evidence (4). Otherwise
                // only disabled, revoked and approval mismatch (1..3) precede
                // the event-state check (6). Later predicates cannot run on a
                // terminal event, and no other state can report that hold.
                let invalid_evidence = u16::from(counts[4]);
                let before_state = counts[1..=4].iter().copied().map(u16::from).sum::<u16>();
                let terminal_holds = u16::from(counts[6]);
                // The unresolved set cannot change during evaluation. Once
                // full (15), every matching rule stops before deduplication
                // (10), queue and runtime checks (11..14), or enqueue (0).
                let past_capacity = counts[0] != 0 || counts[10..=14].iter().any(|n| *n != 0);
                if !(1..=32).contains(&total)
                    || (invalid_evidence != 0 && invalid_evidence != total)
                    || (terminal && before_state + terminal_holds != total)
                    || (!terminal && terminal_holds != 0)
                    || (counts[15] != 0 && past_capacity)
                {
                    return Err(ContractError::InvalidIdentifier);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

/// Counts must belong to the latest retained revision of this exact candidate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationAdmissionRow {
    /// Deployment-scoped immutable review identity.
    pub candidate_id: ContentDigest,
    /// Exact latest event revision.
    pub event_revision: u64,
    /// Full observed event digest.
    pub event_digest: ContentDigest,
    /// Historical admission only, never authority to dispatch.
    pub decision: NotificationAdmission,
}

/// Additive response to an explicit standing-counts query. Both parts come from
/// one snapshot, with exactly one summary for every row, including unknowns.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationAdmissionPage {
    /// The unchanged v1 inventory and head pin.
    pub inventory: NotificationOutboxPage,
    /// Latest decisions in the same strict event order.
    pub admissions: Vec<NotificationAdmissionRow>,
}

impl NotificationAdmissionPage {
    /// Enforce one-to-one binding and a nonempty evaluation of at most 32 rules.
    pub fn validate(&self) -> Result<(), ContractError> {
        self.inventory.validate()?;
        if self.admissions.len() != self.inventory.entries.len() {
            return Err(ContractError::InvalidIdentifier);
        }
        for (row, entry) in self.admissions.iter().zip(&self.inventory.entries) {
            if row.candidate_id != entry.candidate_id
                || row.event_revision != entry.latest.event_revision
                || row.event_digest != entry.latest.event_digest
            {
                return Err(ContractError::InvalidIdentifier);
            }
            row.decision
                .validate_for(entry.latest.state, row.event_revision)?;
        }
        Ok(())
    }
}

impl CanonicalEncode for NotificationAdmissionPage {
    fn try_canonical_bytes(&self) -> Result<Vec<u8>, ContractError> {
        self.validate()?;
        encode_validated(self)
    }

    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        self.inventory.encode_canonical(e);
        e.u32(self.admissions.len() as u32);
        for row in &self.admissions {
            e.digest(row.candidate_id);
            e.u64(row.event_revision);
            e.digest(row.event_digest);
            match row.decision {
                NotificationAdmission::Unknown => e.tag(0),
                NotificationAdmission::SnapshotUnavailable => e.tag(1),
                NotificationAdmission::MissingEvent => e.tag(2),
                NotificationAdmission::Superseded(newer) => {
                    e.tag(3);
                    e.u64(newer);
                }
                NotificationAdmission::Evaluated(counts) => {
                    e.tag(4);
                    for count in counts {
                        e.tag(count);
                    }
                }
            }
        }
    }
}

impl CanonicalDecode for NotificationAdmissionPage {
    fn decode_canonical(d: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let inventory = NotificationOutboxPage::decode_canonical(d)?;
        let len = d.u32()? as usize;
        if len != inventory.entries.len() {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut admissions = Vec::with_capacity(len);
        for _ in 0..len {
            admissions.push(NotificationAdmissionRow {
                candidate_id: d.digest()?,
                event_revision: d.u64()?,
                event_digest: d.digest()?,
                decision: match d.tag()? {
                    0 => NotificationAdmission::Unknown,
                    1 => NotificationAdmission::SnapshotUnavailable,
                    2 => NotificationAdmission::MissingEvent,
                    3 => NotificationAdmission::Superseded(d.u64()?),
                    4 => {
                        let mut counts = [0; 16];
                        for count in &mut counts {
                            *count = d.tag()?;
                        }
                        NotificationAdmission::Evaluated(counts)
                    }
                    _ => return Err(ContractError::InvalidIdentifier),
                },
            });
        }
        let value = Self {
            inventory,
            admissions,
        };
        value.validate()?;
        Ok(value)
    }
}

/// Checks bounded paging and cursor pinning before any local discovery or connection.
/// This validates request shape only and grants no inventory, evidence, or effect authority.
pub fn validate_query(
    max_entries: u32,
    after_event_id: Option<&EventId>,
    expected_head: Option<EffectJournalPin>,
) -> Result<(), ContractError> {
    if max_entries == 0 || max_entries as usize > MAX_NOTIFICATION_OUTBOX_PAGE_ENTRIES {
        return Err(ContractError::InvalidIdentifier);
    }
    if let Some(id) = after_event_id {
        validate_event_id(id)?;
        if expected_head.is_none() {
            return Err(ContractError::InvalidIdentifier);
        }
    }
    if let Some(pin) = expected_head {
        validate_pin(pin)?;
    }
    Ok(())
}

pub(crate) fn decode_event_id(d: &mut CanonicalDecoder<'_>) -> Result<EventId, ContractError> {
    let text = d.text()?;
    if text.is_empty() || text.len() > MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES {
        return Err(ContractError::InvalidIdentifier);
    }
    let id = EventId::parse(text)?;
    validate_event_id(&id)?;
    Ok(id)
}

fn validate_event_id(id: &EventId) -> Result<(), ContractError> {
    if id.as_str().len() > MAX_NOTIFICATION_REVIEW_EVENT_ID_BYTES
        || id.as_str().bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(ContractError::InvalidIdentifier);
    }
    Ok(())
}

fn validate_pin(pin: EffectJournalPin) -> Result<(), ContractError> {
    if pin.sequence == 0 || pin.sequence > MAX_NOTIFICATION_OUTBOX_HISTORY_RECORDS {
        return Err(ContractError::InvalidIdentifier);
    }
    validate_digest(pin.root)
}

// Validate before encoding. Laboratory provenance is process-local and
// cannot be recovered by validating the bytes after a round trip.
fn encode_validated(value: &impl CanonicalEncode) -> Result<Vec<u8>, ContractError> {
    let mut encoder = CanonicalEncoder::new();
    value.encode_canonical(&mut encoder);
    encoder.finish_checked()
}

fn validate_digest(digest: ContentDigest) -> Result<(), ContractError> {
    if digest.algorithm() != DigestAlgorithm::Sha256
        || digest.is_laboratory()
        || digest.bytes() == [0; 32]
    {
        return Err(ContractError::InvalidDigest);
    }
    Ok(())
}
