#![forbid(unsafe_code)]
//! Metadata-only observer custody readback. Archived answers are never exposed as current facts.

use std::collections::BTreeMap;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, ContentDigest, EvidenceDelta, EvidenceDeltaBatch,
    LedgerAnchor, Plane, SensorId, TimestampNs,
};
use fss_projection_store::{HistoryChainMode, ProjectionAnchor};

use super::result::quote;
use super::{ReportCatalogError, ReportCatalogFamily, ReportCatalogRow};
use crate::ingest::privacy_mask::{binding_digest, mask_object_id};
use crate::observer_cognition::retained::{
    MAX_OBSERVER_EVENT_BYTES, OBSERVER_EVENT_DOMAIN, OBSERVER_EVENT_FAMILY, RetainedObserverEvent,
    RetainedObserverEventKind,
};
use crate::retained_source::{ImmutableRetainedSource, RetainedSource};

/// Current interpretation of historical observer metadata; none of these grants answer access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserverCatalogCurrentness {
    /// A lifecycle/refusal declaration has no observation content.
    LifecycleOnly,
    /// A historical receipt exists, but current source/privacy custody has not been established.
    HistoricalReceiptUnrevalidated,
    /// A later session, reset, provider change, or retention gap invalidated the old context.
    SupersededByLifecycle,
    /// The current declared privacy binding differs from the historical receipt.
    PrivacyBindingChanged,
    /// Current deletion authority withdraws at least one referenced source/proof object.
    SourceDeleted,
}

impl ObserverCatalogCurrentness {
    /// Stable schema spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LifecycleOnly => "lifecycle_only",
            Self::HistoricalReceiptUnrevalidated => "historical_receipt_unrevalidated",
            Self::SupersededByLifecycle => "superseded_by_lifecycle",
            Self::PrivacyBindingChanged => "privacy_binding_changed",
            Self::SourceDeleted => "source_deleted",
        }
    }
}

/// Typed reasons content or coverage remains unavailable, separate from an empty match set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserverCatalogGap {
    /// This operation admits metadata, never observer answer bodies or coordinates.
    MetadataOnlyContentOmitted,
    /// The durable producer retains scalar metadata and a commitment, never answer bodies.
    AnswerContentNotRetained,
    /// Original frame custody was not independently reopened by this metadata query.
    SourceCustodyNotRevalidated,
    /// A source/proof reference has current committed deletion authority.
    SourceDeleted,
    /// Complete current privacy proof custody was not reconstructed.
    CurrentPrivacyNotRevalidated,
    /// Exact lazy pre-egress firewall proof custody was not independently reconstructed.
    RedactionProofNotRevalidated,
    /// A changed current privacy declaration prevents use of the prior answer.
    PrivacyBindingChanged,
    /// A later lifecycle declaration invalidated the historical observer context.
    SupersededByLifecycle,
    /// The retained producer explicitly declared missing outcomes or unavailable observation.
    RetentionGap,
}

impl ObserverCatalogGap {
    /// Stable schema spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MetadataOnlyContentOmitted => "observer_content_omitted_metadata_only",
            Self::AnswerContentNotRetained => "observer_answer_content_not_retained",
            Self::SourceCustodyNotRevalidated => "source_custody_not_revalidated",
            Self::SourceDeleted => "source_deleted",
            Self::CurrentPrivacyNotRevalidated => "current_privacy_not_revalidated",
            Self::RedactionProofNotRevalidated => "redaction_proof_not_revalidated",
            Self::PrivacyBindingChanged => "privacy_binding_changed",
            Self::SupersededByLifecycle => "superseded_by_lifecycle",
            Self::RetentionGap => "retention_gap",
        }
    }
}

/// Bounded observer metadata safe to return without reading original media or provider logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObserverCatalogMetadata {
    /// Exact retained event kind.
    pub event_kind: &'static str,
    /// Sensor scope; an unscoped gap invalidates prior beats across the site.
    pub sensor_id: Option<SensorId>,
    /// Producer identity, without a mutable provider connection.
    pub daemon_id: String,
    /// Daemon monotonic recording time; not UTC.
    pub recorded_at_ns: TimestampNs,
    /// Verified previously committed prefix used by the producer.
    pub evidence_basis: ProjectionAnchor,
    /// Explicit currentness limitation.
    pub currentness: ObserverCatalogCurrentness,
    /// Explicit typed omissions, never inferred successful absence.
    pub gaps: Vec<ObserverCatalogGap>,
    /// Canonical JSON of bounded lifecycle/accounting selectors. Contains no answer values,
    /// spatial coordinates, provider-log identifiers, transcript, or recurrent state.
    pub details_json: String,
}

impl ObserverCatalogMetadata {
    /// Exact schema projection included in the existing report row and its selection digest.
    pub fn to_json(&self) -> String {
        object([
            ("event_kind", quote(self.event_kind)),
            (
                "sensor_id",
                self.sensor_id
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), |id| quote(id.as_str())),
            ),
            ("daemon_id", quote(&self.daemon_id)),
            (
                "recorded_monotonic_ns",
                quote(&self.recorded_at_ns.0.to_string()),
            ),
            (
                "evidence_basis",
                object([
                    (
                        "commit_sequence",
                        quote(&self.evidence_basis.commit_sequence.to_string()),
                    ),
                    (
                        "authority_root",
                        quote(&self.evidence_basis.authority_root.to_text()),
                    ),
                    (
                        "history_root",
                        quote(&self.evidence_basis.history_root.to_text()),
                    ),
                    (
                        "high_water_digest",
                        quote(&self.evidence_basis.high_water_digest.to_text()),
                    ),
                ]),
            ),
            ("currentness", quote(self.currentness.as_str())),
            (
                "gaps",
                format!(
                    "[{}]",
                    self.gaps
                        .iter()
                        .map(|gap| quote(gap.as_str()))
                        .collect::<Vec<_>>()
                        .join(",")
                ),
            ),
            ("details", self.details_json.clone()),
            ("answer_content", quote("not_retained")),
            ("transcript_access", quote("not_performed")),
            ("effect_authority", "false".to_owned()),
        ])
    }
}

fn object<const N: usize>(fields: [(&str, String); N]) -> String {
    format!(
        "{{{}}}",
        fields
            .into_iter()
            .map(|(key, value)| format!("{}:{value}", quote(key)))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Reconstruct the same v2 projection-prefix commitments used by the native daemon Combiner.
/// This bounded metadata-only traversal does not create a second durable truth store.
#[allow(clippy::result_large_err)]
pub(super) fn prefixes(
    source: &dyn RetainedSource,
) -> Result<BTreeMap<u64, ProjectionAnchor>, ReportCatalogError> {
    let batches = source.ledger().batches();
    let genesis = batches.first().map_or_else(
        || LedgerAnchor::genesis(source.site_lineage()),
        |batch| batch.basis_anchor.clone(),
    );
    if genesis.commit_sequence != 0 || genesis.site_lineage != source.site_lineage() {
        return Err(ReportCatalogError::InvalidRecord);
    }
    let mode = HistoryChainMode::V2MerkleEpoch;
    let mut anchor =
        ProjectionAnchor::genesis(&genesis, mode).map_err(|_| ReportCatalogError::InvalidRecord)?;
    let mut result = BTreeMap::from([(0, anchor)]);
    for batch in batches {
        anchor = ProjectionAnchor {
            commit_sequence: batch.new_anchor.commit_sequence,
            authority_root: batch.new_anchor.state_root,
            history_root: mode
                .successor_root(
                    anchor.history_root,
                    batch.new_anchor.commit_sequence,
                    batch.batch_digest,
                    &batch.new_anchor,
                )
                .map_err(|_| ReportCatalogError::InvalidRecord)?,
            high_water_digest: batch.batch_digest,
        };
        if result.insert(anchor.commit_sequence, anchor).is_some() {
            return Err(ReportCatalogError::InvalidRecord);
        }
    }
    Ok(result)
}

#[allow(clippy::result_large_err)]
pub(super) fn read(
    source: &ImmutableRetainedSource<'_>,
    batch: &EvidenceDeltaBatch,
    delta: &EvidenceDelta,
    prefixes: &BTreeMap<u64, ProjectionAnchor>,
) -> Result<ReportCatalogRow, ReportCatalogError> {
    let record = read_record(source, batch, delta, prefixes)?;
    Ok(project_record(source, batch, delta, &record))
}

/// Verify one canonical record without constructing its rendered metadata row. The windowed
/// reader uses this during the complete lifecycle scan, retaining only declaration references.
#[allow(clippy::result_large_err)]
pub(super) fn read_record(
    source: &ImmutableRetainedSource<'_>,
    batch: &EvidenceDeltaBatch,
    delta: &EvidenceDelta,
    prefixes: &BTreeMap<u64, ProjectionAnchor>,
) -> Result<RetainedObserverEvent, ReportCatalogError> {
    let digest = delta.payload_digest;
    let identity = digest.to_text();
    if delta.family != OBSERVER_EVENT_FAMILY
        || delta.object_id.as_str() != format!("obj:observer-event:{identity}")
        || delta.delta_id != format!("delta:observer-event:{identity}")
        || delta.witness_digest != Some(digest)
        || batch.children.binary_search(&digest).is_err()
    {
        return Err(ReportCatalogError::InvalidRecord);
    }

    let bytes = source
        .read_object_bounded(digest, MAX_OBSERVER_EVENT_BYTES)
        .map_err(ReportCatalogError::Source)?;
    let record =
        RetainedObserverEvent::decode(&bytes).map_err(|_| ReportCatalogError::InvalidRecord)?;
    if ContentDigest::sha256(&bytes) != digest
        || record
            .encode()
            .map_err(|_| ReportCatalogError::InvalidRecord)?
            != bytes
        || record.site_id != source.site_lineage()
        || record.validity() != delta.validity
        || record.evidence_basis.commit_sequence >= batch.new_anchor.commit_sequence
        || prefixes.get(&record.evidence_basis.commit_sequence) != Some(&record.evidence_basis)
    {
        return Err(ReportCatalogError::InvalidRecord);
    }

    Ok(record)
}

fn project_record(
    source: &ImmutableRetainedSource<'_>,
    batch: &EvidenceDeltaBatch,
    delta: &EvidenceDelta,
    record: &RetainedObserverEvent,
) -> ReportCatalogRow {
    let digest = delta.payload_digest;
    let identity = digest.to_text();

    // These are authority-declaration comparisons only. We do not open source pixels or
    // claim complete privacy proof custody. Even an unchanged declaration never releases
    // answer content under this metadata-only operation.
    let declared_binding = record.sensor_id().and_then(|sensor| {
        let object = mask_object_id(sensor).ok()?;
        match source.ledger().current().objects.get(&object) {
            None => Some(binding_digest(None)),
            Some(revision)
                if revision.family == "privacy_mask_policy"
                    && revision.plane == Plane::Authority =>
            {
                Some(binding_digest(Some(revision.payload_digest)))
            }
            Some(_) => None,
        }
    });
    let deleted = record.event.receipt().is_some_and(|receipt| {
        [
            Some(receipt.source_frame_digest),
            Some(receipt.redaction_receipt_digest),
            Some(receipt.mask_binding_digest),
            Some(receipt.egress_extra_mask_digest),
            Some(receipt.osd_ignore_digest),
            Some(receipt.question_contract_digest),
        ]
        .into_iter()
        .flatten()
        .any(|reference| source.snapshot().deletions.object(reference).is_some())
    });
    let metadata = summarize(record, declared_binding, deleted);
    ReportCatalogRow {
        family: ReportCatalogFamily::ObserverEvent,
        report_digest: digest,
        record_digest: digest,
        provenance_root: digest,
        // Native pack publication has no legacy spool publication slot. Keep a typed virtual
        // handle in the existing scalar field; never call the legacy publication reader.
        publication_slot: format!("observer-event:{identity}"),
        schema: OBSERVER_EVENT_DOMAIN.to_owned(),
        validity: delta.validity,
        committed_sequence: batch.new_anchor.commit_sequence,
        model_run: None,
        observer_event: Some(metadata),
    }
}

fn summarize(
    record: &RetainedObserverEvent,
    declared_binding: Option<ContentDigest>,
    deleted: bool,
) -> ObserverCatalogMetadata {
    let mut currentness = ObserverCatalogCurrentness::LifecycleOnly;
    let mut gaps = Vec::new();
    let details_json = match &record.event {
        RetainedObserverEventKind::SessionOpened {
            provider_id,
            session_id,
            memory_epoch,
            ..
        } => object([
            ("provider_id", quote(provider_id)),
            ("session_id", quote(session_id)),
            ("memory_epoch", quote(&memory_epoch.to_string())),
        ]),
        RetainedObserverEventKind::CameraReset {
            reason,
            memory_epoch,
            mask_epoch,
            ..
        } => object([
            ("reason", quote(reason.as_str())),
            ("memory_epoch", quote(&memory_epoch.to_string())),
            ("mask_epoch", quote(&mask_epoch.to_string())),
        ]),
        RetainedObserverEventKind::BeatAccepted(receipt) => {
            currentness = ObserverCatalogCurrentness::HistoricalReceiptUnrevalidated;
            gaps.push(ObserverCatalogGap::MetadataOnlyContentOmitted);
            gaps.push(ObserverCatalogGap::AnswerContentNotRetained);
            gaps.push(ObserverCatalogGap::RedactionProofNotRevalidated);
            if deleted {
                currentness = ObserverCatalogCurrentness::SourceDeleted;
                gaps.push(ObserverCatalogGap::SourceDeleted);
            } else {
                gaps.push(ObserverCatalogGap::SourceCustodyNotRevalidated);
            }
            if declared_binding.is_some_and(|binding| binding != receipt.mask_binding_digest) {
                if !deleted {
                    currentness = ObserverCatalogCurrentness::PrivacyBindingChanged;
                }
                gaps.push(ObserverCatalogGap::PrivacyBindingChanged);
            } else {
                gaps.push(ObserverCatalogGap::CurrentPrivacyNotRevalidated);
            }
            object([
                (
                    "original_receipt_digest",
                    quote(&receipt.original_receipt_digest.to_text()),
                ),
                ("session_id", quote(&receipt.session_id)),
                ("memory_epoch", quote(&receipt.memory_epoch.to_string())),
                ("question_epoch", quote(&receipt.question_epoch.to_string())),
                ("beat_seq", quote(&receipt.beat_seq.to_string())),
                ("provider_id", quote(&receipt.lineage.provider_id)),
                ("resolved_model", quote(&receipt.lineage.resolved_model)),
                ("provenance", quote(receipt.provenance.as_str())),
                (
                    "declared_knowledge_state",
                    quote(receipt.knowledge_state.as_str()),
                ),
                (
                    "source_frame_digest",
                    quote(&receipt.source_frame_digest.to_text()),
                ),
                (
                    "mask_binding_digest",
                    quote(&receipt.mask_binding_digest.to_text()),
                ),
                (
                    "observation_lag_ns",
                    quote(&receipt.observation_lag_ns.to_string()),
                ),
                ("cost_micro_usd", quote(&receipt.cost_micro_usd.to_string())),
                ("input_tokens", quote(&receipt.input_tokens.to_string())),
                ("output_tokens", quote(&receipt.output_tokens.to_string())),
                (
                    "reasoning_tokens",
                    receipt
                        .reasoning_tokens
                        .map_or_else(|| "null".to_owned(), |count| quote(&count.to_string())),
                ),
                (
                    "provider_retention_contract",
                    quote(receipt.provider_retention_contract.as_str()),
                ),
                (
                    "answers_omitted",
                    quote(&receipt.omitted_answer_count.to_string()),
                ),
            ])
        }
        RetainedObserverEventKind::StaleBeatDropped {
            beat_session_id,
            beat_memory_epoch,
            expected_memory_epoch,
            ..
        } => object([
            ("beat_session_id", quote(beat_session_id)),
            ("beat_memory_epoch", quote(&beat_memory_epoch.to_string())),
            (
                "expected_memory_epoch",
                quote(&expected_memory_epoch.to_string()),
            ),
        ]),
        RetainedObserverEventKind::BudgetExceeded { error_id, rung, .. } => object([
            ("error_id", quote(error_id)),
            ("rung", quote(&rung.to_string())),
        ]),
        RetainedObserverEventKind::ProviderSwitched { provider_id, .. } => {
            object([("provider_id", quote(provider_id))])
        }
        RetainedObserverEventKind::AdjudicationRefused {
            request_id, reason, ..
        } => object([("request_id", quote(request_id)), ("reason", quote(reason))]),
        RetainedObserverEventKind::Gap {
            reason,
            dropped_count,
            ..
        } => {
            gaps.push(ObserverCatalogGap::RetentionGap);
            object([
                ("reason", quote(reason)),
                ("dropped_count", quote(&dropped_count.to_string())),
                (
                    "gap_extent",
                    quote(if *dropped_count == 0 {
                        "unknown"
                    } else {
                        "at_least_declared_count"
                    }),
                ),
                ("absence_evidence", "false".to_owned()),
            ])
        }
    };
    ObserverCatalogMetadata {
        event_kind: record.event.as_str(),
        sensor_id: record.sensor_id().cloned(),
        daemon_id: record.daemon_id.clone(),
        recorded_at_ns: record.recorded_at_ns,
        evidence_basis: record.evidence_basis,
        currentness,
        gaps,
        details_json,
    }
}

/// Apply complete-index lifecycle invalidators before filtering or pagination. An old beat
/// cannot become current by selecting a time range that hides a later reset. An unscoped
/// process boundary invalidates prior beats across this verified site history, including
/// those produced by a daemon identity that changed on restart.
pub(super) fn mark_superseded(rows: &mut [ReportCatalogRow]) {
    let mut index = LifecycleIndex::default();
    for row in rows.iter() {
        let Some(metadata) = &row.observer_event else {
            continue;
        };
        if matches!(
            metadata.event_kind,
            "session_opened" | "camera_reset" | "provider_switched" | "gap"
        ) {
            index.observe_scope(metadata.sensor_id.as_ref(), row.committed_sequence);
        }
    }
    for row in rows {
        index.mark(row);
    }
}

/// Complete latest lifecycle invalidator per sensor plus the latest site-wide gap. It is
/// reconstructed from verified records at one immutable authority anchor, never persisted.
#[derive(Default)]
pub(super) struct LifecycleIndex {
    sensors: BTreeMap<SensorId, u64>,
    site: Option<u64>,
}

impl LifecycleIndex {
    pub(super) fn observe(&mut self, record: &RetainedObserverEvent, sequence: u64) {
        if matches!(
            &record.event,
            RetainedObserverEventKind::SessionOpened { .. }
                | RetainedObserverEventKind::CameraReset { .. }
                | RetainedObserverEventKind::ProviderSwitched { .. }
                | RetainedObserverEventKind::Gap { .. }
        ) {
            self.observe_scope(record.sensor_id(), sequence);
        }
    }

    fn observe_scope(&mut self, sensor: Option<&SensorId>, sequence: u64) {
        if let Some(sensor) = sensor {
            self.sensors
                .entry(sensor.clone())
                .and_modify(|latest| *latest = (*latest).max(sequence))
                .or_insert(sequence);
        } else {
            self.site = Some(self.site.map_or(sequence, |latest| latest.max(sequence)));
        }
    }

    pub(super) fn encode_canonical(&self, encoder: &mut CanonicalEncoder) {
        encoder.bool(self.site.is_some());
        if let Some(sequence) = self.site {
            encoder.u64(sequence);
        }
        encoder.u64(self.sensors.len() as u64);
        for (sensor, sequence) in &self.sensors {
            sensor.encode_canonical(encoder);
            encoder.u64(*sequence);
        }
    }

    pub(super) fn mark(&self, row: &mut ReportCatalogRow) {
        let Some(metadata) = &mut row.observer_event else {
            return;
        };
        if metadata.event_kind != "beat_accepted" {
            return;
        }
        let sensor_invalidated = metadata
            .sensor_id
            .as_ref()
            .and_then(|sensor| self.sensors.get(sensor))
            .is_some_and(|sequence| *sequence >= row.committed_sequence);
        let site_invalidated = self
            .site
            .is_some_and(|sequence| sequence >= row.committed_sequence);
        if sensor_invalidated || site_invalidated {
            if metadata.currentness == ObserverCatalogCurrentness::HistoricalReceiptUnrevalidated {
                metadata.currentness = ObserverCatalogCurrentness::SupersededByLifecycle;
            }
            metadata
                .gaps
                .push(ObserverCatalogGap::SupersededByLifecycle);
        }
    }
}
