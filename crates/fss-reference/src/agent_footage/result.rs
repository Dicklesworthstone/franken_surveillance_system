#![forbid(unsafe_code)]
//! Native query plan, exact continuation owner and epistemic projection.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use super::*;
use crate::agent_follow::snapshot_anchor_token;
use crate::agent_orient::{DeploymentSnapshot, RetainedEvent};
use fss_core::{
    AgentQueryPlan, AgentView, BudgetQuantitiesSpec, BudgetVector, ContinuationCursor,
    ContinuationEntry, ContinuationPage, ContinuationScope, ContinuationStream,
    ContinuationStreamPublishParams, EnvelopeCoverage, EnvelopeEpistemic, EnvelopeProposition,
    EventId, EventKind, EventState, EvidenceEdgeRelation, KnowledgeState, MissionId,
    QueryCompletenessRequested, QueryInterpretation, QueryReadReceipt, SessionId, TimestampNs,
    admit_query_read, reference_contract_basis,
};

/// Maximum explicit current-revision evidence links returned for one capsule page.
pub(super) const MAX_ANALYSIS_LINKS: usize = 64;

/// A committed event evidence edge that explicitly names a capsule on this page.
#[derive(Clone, Debug, Eq, PartialEq)]
struct AnalysisLink {
    capsule: ContentDigest,
    event_id: EventId,
    revision: u64,
    state: EventState,
    kind: EventKind,
    event_root: ContentDigest,
    revision_digest: ContentDigest,
    edge_index: usize,
    evidence: ContentDigest,
    relation: EvidenceEdgeRelation,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PageAnalysis {
    Complete(Vec<AnalysisLink>),
    OverBudget,
}

impl PageAnalysis {
    fn complete_links(&self) -> Option<&[AnalysisLink]> {
        match self {
            Self::Complete(links) => Some(links),
            Self::OverBudget => None,
        }
    }
}

fn page_analysis(events: &[RetainedEvent], rows: &[FootageQueryRow]) -> PageAnalysis {
    let capsules: BTreeSet<_> = rows.iter().map(|row| row.capsule_digest).collect();
    let mut links = Vec::new();
    if capsules.is_empty() {
        return PageAnalysis::Complete(links);
    }
    // Snapshot events are ordered by event ID. Preserve canonical evidence-edge order
    // within each latest revision, including contradicting and derived-from relations.
    for retained in events {
        let event = &retained.event;
        for (edge_index, edge) in event.evidence.iter().enumerate() {
            let Some(capsule) = edge
                .capsule_digest
                .filter(|digest| capsules.contains(digest))
            else {
                continue;
            };
            if links.len() == MAX_ANALYSIS_LINKS {
                return PageAnalysis::OverBudget;
            }
            links.push(AnalysisLink {
                capsule,
                event_id: event.event_id.clone(),
                revision: event.revision,
                state: event.state,
                kind: event.kind,
                event_root: retained.event_root,
                revision_digest: retained.revision_digest,
                edge_index,
                evidence: edge.digest,
                relation: edge.relation,
            });
        }
    }
    PageAnalysis::Complete(links)
}

/// One exact verified page with the native read receipt and complete-index selection witness.
#[derive(Clone, Debug, PartialEq)]
pub struct DeploymentFootageQuery {
    filter: FootageQueryFilter,
    analysis: PageAnalysis,
    /// Full verified metadata snapshot at the query's committed head.
    pub snapshot: DeploymentSnapshot,
    /// Native AOP-005 compiled metadata query plan.
    pub plan: AgentQueryPlan,
    /// Read admission allowance; not a measured latency or identity-authentication receipt.
    pub admission: QueryReadReceipt,
    /// Exact authority and effect-prefix token.
    pub anchor_token: String,
    /// Canonical identity of this exact cursor request.
    pub request_digest: ContentDigest,
    /// Complete verified file/native-import capsule index witness, including unselected rows.
    pub selection_witness: ContentDigest,
    /// Exact result-page fingerprint.
    pub decision_digest: ContentDigest,
    /// Deterministic reference query session (not a durable workspace).
    pub session_id: SessionId,
    /// Explicit metadata-query mission, carrying no effect authority.
    pub mission_id: MissionId,
    /// All verified capsule records before filtering.
    pub scanned_capsules: usize,
    /// Total matching records, independent of this page's length.
    pub matched_capsules: usize,
    /// Maximal closed ranges unmatched by any admitted capsule's declared endpoints. Available
    /// for exact sensor/stream queries with two finite bounds. Computed before pagination.
    /// An empty vector does not establish recording continuity, clock alignment or observability.
    pub metadata_gaps: Option<Vec<RangeInclusive<i128>>>,
    /// Complete imports outside the admitted file/native-camera/TUTK adapter set.
    pub other_adapter_imports: usize,
    /// Native cursor consumed by this page.
    pub cursor: ContinuationCursor,
    /// Exact page and continuation from the existing owner.
    pub page: ContinuationPage,
    /// Metadata in deterministic import-identity/segment order.
    pub rows: Vec<FootageQueryRow>,
    /// Actual metadata payload bytes, including initial/final snapshots and rereads.
    /// Filesystem framing and syscall overhead are not measured here.
    pub metadata_bytes_read: u64,
    /// File/object payload reads under the same non-replenishing allowance.
    pub metadata_objects_read: u64,
}
impl DeploymentFootageQuery {
    /// Matching records remaining after this page; never physical-world omissions.
    pub fn remaining_capsules(&self) -> usize {
        self.matched_capsules - (self.cursor.position as usize + self.rows.len())
    }
    /// Declared metadata knowledge with unconditional time, payload and absence residuals.
    pub fn epistemic(&self) -> EnvelopeEpistemic {
        let mut propositions=vec![EnvelopeProposition {
            id:"claim:footage:record-selection".to_owned(),
            statement:format!("Verified {} retained completed-import capsule metadata records from admitted file and native HTTP/RTSP/TUTK adapters; {} overlap the requested source-native filters; this page returns {} from position {}; {} remain. Other-adapter completed imports outside this scope: {}. Metadata availability is verified; original-source reconstruction and source payload availability are unknown.",
                self.scanned_capsules,self.matched_capsules,self.rows.len(),self.cursor.position,self.remaining_capsules(),self.other_adapter_imports),
            state:KnowledgeState::Known,provenance:"derived".to_owned(),
            evidence:vec![self.selection_witness.to_text()],
        },EnvelopeProposition {
            id:"claim:footage:physical-observability".to_owned(),
            statement:"Physical presence, absence, live coverage, current source-payload availability, adapter-origin reconstruction, trusted UTC and capture-time precision are unknown. Zero matches or gap_before=false cannot establish physical absence or continuous recording. No source-media or adapter-origin proof bytes were read.".to_owned(),
            state:KnowledgeState::Unknown,provenance:"derived".to_owned(),evidence:Vec::new(),
        }];
        if let Some(gaps) = &self.metadata_gaps {
            propositions.push(EnvelopeProposition {
                id: "claim:footage:window-index".to_owned(),
                statement: format!(
                    "Across all matching pages, the requested closed source-native range contains {} intervals outside every admitted capsule's declared endpoints. This compares indexed numbers only; uncertainty intervals, missing payloads and unaligned clocks prevent a recording-continuity or physical-coverage claim.",
                    gaps.len()
                ),
                state: KnowledgeState::Known,
                provenance: "derived".to_owned(),
                evidence: vec![self.selection_witness.to_text()],
            });
            for (index, gap) in gaps.iter().enumerate() {
                propositions.push(EnvelopeProposition {
                    id: format!("claim:footage:metadata-gap:{index}"),
                    statement: format!(
                        "source_native_start_ns={}, source_native_end_ns={}, endpoints=inclusive, reason=no_overlapping_admitted_capsule_metadata. An observation from this range cannot be established from the indexed metadata.",
                        gap.start(), gap.end()
                    ),
                    state: KnowledgeState::NotObservable,
                    provenance: "derived".to_owned(),
                    evidence: vec![self.selection_witness.to_text()],
                });
            }
        }
        let links = self.analysis.complete_links();
        let (state, statement) = match links {
            Some(links) => (
                KnowledgeState::Known,
                format!(
                    "{} evidence edges in the latest committed event revisions explicitly name a capsule on this page. Other forms of analysis and older revisions are outside this lookup. An unlinked capsule may still have been analyzed.",
                    links.len()
                ),
            ),
            None => (
                KnowledgeState::Unknown,
                format!(
                    "analysis_links_over_budget: more than {MAX_ANALYSIS_LINKS} current event evidence edges explicitly name capsules on this page. The complete link projection was withheld. Supporting, contradicting and other relations and the exact total remain undisclosed."
                ),
            ),
        };
        propositions.push(EnvelopeProposition {
            id: "claim:footage:analysis-index".to_owned(),
            statement,
            state,
            provenance: "derived".to_owned(),
            evidence: vec![self.decision_digest.to_text()],
        });
        for link in links.unwrap_or_default() {
            propositions.push(EnvelopeProposition {
                id: format!("claim:footage:analysis:{}:{}", hex(link.revision_digest), link.edge_index),
                statement: format!(
                    "Recorded event evidence link: capsule_digest={}, event_id={}, revision={}, event_root={}, revision_digest={}, kind={}, state={}, evidence_digest={}, relation={}. The event classification is the retained hypothesis.",
                    link.capsule, link.event_id.as_str(), link.revision, link.event_root,
                    link.revision_digest, link.kind.as_str(), link.state.as_str(), link.evidence,
                    link.relation.as_str(),
                ),
                state: KnowledgeState::Known,
                provenance: "derived".to_owned(),
                evidence: vec![link.capsule.to_text(), link.revision_digest.to_text(), link.evidence.to_text()],
            });
        }
        for row in &self.rows {
            let c = &row.capsule;
            propositions.push(EnvelopeProposition {
                id:format!("claim:footage:{}:{}",hex(row.import_identity),row.segment_index),
                statement:format!("Retained capsule metadata: import_identity={}, import_root={}, manifest_digest={}, capsule_id={}, capsule_digest={}, sensor={}, stream={}, sequence={}, declared_capture_interval_ns=[{},{}], clock_basis={}, capture_time_label={}, time_uncertainty=unknown, receive_time_ns={}, segment_index={}, source_offset={}, source_len={}, segment_digest={}, input_digest={}, input_bytes={}, format={}, adapter_id={}, adapter_generation={}, declared_origin_digest={}, adapter_origin_verification=not_performed, frame_count={}, gap_before={}, completion_commit={}, metadata_availability=verified, source_payload_availability=unknown. Source-native endpoints are not UTC and a broad interval is not a precise occurrence time.",
                    row.import_identity,row.import_root,row.manifest_digest,c.capsule_id.as_str(),row.capsule_digest,
                    c.sensor_id.as_str(),c.stream_id.as_str(),c.sequence,c.capture.earliest.0,c.capture.latest.0,
                    c.clock_basis.as_str(),row.capture_time_label,c.receive_time.0,row.segment_index,row.source_offset,
                    row.source_len,c.source_digest,row.input_digest,row.input_bytes,row.format,row.adapter_id,row.adapter_generation,
                    row.declared_origin_digest.map_or_else(|| "not_applicable".to_owned(), |digest| digest.to_text()),
                    c.frame_count,c.gap_before,row.committed_sequence),
                state:KnowledgeState::Known,provenance:"derived".to_owned(),
                evidence:vec![row.import_root.to_text(),row.manifest_digest.to_text(),row.capsule_digest.to_text()],
            });
        }
        EnvelopeEpistemic { propositions, assumptions:vec![self.filter.description(),
            "The principal is an audit label, not authentication. This query grants no effect or raw-media authority.".to_owned(),
            "The global spool doctor was not run; the snapshot's conservative attention verdict is not a full health inspection.".to_owned()],
            invalidators:vec!["Any authority/effect head, layout, selected metadata, publication or deletion change requires a new query.".to_owned(),
                "Changing principal, filter, page size or read limits invalidates continuations.".to_owned()] }
    }
    /// Index completeness is separate from payload availability and physical observability.
    pub fn coverage(&self) -> EnvelopeCoverage {
        let remaining = self.remaining_capsules();
        let mut omission_reasons = Vec::new();
        if remaining > 0 {
            omission_reasons.push(
                "remaining matching metadata is available through the exact continuation"
                    .to_owned(),
            );
        }
        let analysis_observed = if matches!(self.analysis, PageAnalysis::OverBudget) {
            omission_reasons.push("analysis_links_over_budget: the entire link projection was withheld; omitted_count and the continuation count only matching capsule rows, and the omitted link count is unknown".to_owned());
            "latest committed event revision evidence searched until the page exceeded its link limit"
        } else {
            "complete latest committed event revision links explicitly naming capsules on this page"
        };
        EnvelopeCoverage {
            authorized_domain: vec![
                "local committed file, HTTP MJPEG, RTSP JPEG, AVC/HEVC recording, catalog, catalog-page, gap-preserving, whole-replay and TUTK live-acquisition import capsule metadata".to_owned(),
                "local latest committed event revision metadata directly referencing a returned capsule".to_owned(),
            ],
            observed_domain: vec![
                "verified metadata of complete, non-deleted imports from the admitted adapters at the exact committed head".to_owned(),
                analysis_observed.to_owned(),
            ],
            not_observable_domain: vec![
                "live unsealed streams, other adapters outside the admitted set, incomplete or deleted imports".to_owned(),
                "adapter-origin reconstruction, original packet/wire validity, source payload availability/content, trusted UTC, physical activity, continuous coverage and absence".to_owned(),
                "analysis outside latest committed event revisions with explicit capsule references".to_owned(),
            ],
            omitted_count: remaining as u64,
            omission_reasons,
            stop_reason: if remaining == 0 { "committed_index_exhausted" } else { "page_limit" }.to_owned(),
        }
    }
}
fn hex(d: ContentDigest) -> String {
    d.to_text()
        .split_once(':')
        .map_or_else(String::new, |(_, h)| h.to_owned())
}

/// Complement of the closed integer intervals within the requested numeric window.
pub(super) fn metadata_gaps(
    from: i128,
    through: i128,
    mut intervals: Vec<(i128, i128)>,
) -> Result<Vec<RangeInclusive<i128>>, FootageQueryError> {
    // Input comes from at most MAX_FOOTAGE_CAPSULES verified rows. Sort a copy so that
    // import/segment ordering and cursor identities remain independent of time ordering.
    intervals.sort_unstable();
    let mut next = from;
    let mut gaps = Vec::new();
    for (start, end) in intervals {
        if start > through {
            break;
        }
        if end < next {
            continue;
        }
        if start > next {
            gaps.push(next..=start - 1);
            if gaps.len() > MAX_FOOTAGE_WINDOW_GAPS {
                return Err(FootageQueryError::OverBudget);
            }
        }
        if end >= through {
            return Ok(gaps);
        }
        next = end + 1;
    }
    if gaps.len() == MAX_FOOTAGE_WINDOW_GAPS {
        return Err(FootageQueryError::OverBudget);
    }
    gaps.push(next..=through);
    Ok(gaps)
}

pub(super) fn compile(
    snapshot: DeploymentSnapshot,
    request: &FootageQueryRequest,
    limits: &FootageQueryLimits,
    ordered: Vec<FootageQueryRow>,
    other_adapter_imports: usize,
) -> Result<DeploymentFootageQuery, FootageQueryError> {
    let anchor_token = snapshot_anchor_token(&snapshot);
    let selected: Vec<_> = ordered
        .iter()
        .filter(|r| request.filter.matches(&r.capsule))
        .collect();
    let metadata_gaps = match (
        &request.filter.sensor,
        &request.filter.stream,
        request.filter.from_ns,
        request.filter.through_ns,
    ) {
        (Some(_), Some(_), Some(from), Some(through)) => Some(metadata_gaps(
            from,
            through,
            selected
                .iter()
                .map(|r| (r.capsule.capture.earliest.0, r.capsule.capture.latest.0))
                .collect(),
        )?),
        _ => None,
    };
    let basis = reference_contract_basis();
    let mut e = CanonicalEncoder::new();
    // Earlier cursors did not bind the current event evidence returned alongside each page.
    e.text("fss.agent_footage.scope.v3");
    basis.encode_canonical(&mut e);
    e.text(&anchor_token);
    request.principal.encode_canonical(&mut e);
    request.filter.encode_canonical(&mut e);
    e.u32(request.max_entries);
    for n in [
        limits.max_imports,
        limits.max_capsules,
        limits.max_objects,
        limits.max_metadata_bytes,
        limits.max_metadata_objects,
        limits.snapshot.max_layout_bytes,
        limits.snapshot.max_journal_bytes,
        limits.snapshot.max_object_bytes,
        limits.snapshot.max_events,
        limits.snapshot.max_revisions_per_event,
    ] {
        e.u64(n as u64);
    }
    let scope = ContentDigest::sha256(&e.finish());
    let suffix = hex(scope);
    let session_id = SessionId::parse(format!("session:footage:{suffix}"))?;
    let mission_id = MissionId::parse(format!("mission:footage:{suffix}"))?;
    let allowance = BudgetVector::from_quantities(BudgetQuantitiesSpec {
        latency_ms: 60_000,
        bytes: limits.max_metadata_bytes as u64,
        storage_operations: limits.max_metadata_objects as u64,
        ..BudgetQuantitiesSpec::ZERO
    });
    let admission = admit_query_read(
        &basis,
        &snapshot.anchor,
        "query",
        request.max_entries,
        allowance,
    )?;
    let interpretation = QueryInterpretation::new(
        "interpretation:retained-file-capsule-metadata",
        request.filter.description(),
        true,
        true,
        None,
    )?;
    let targets = if selected.len() <= 128 {
        selected
            .iter()
            .map(|r| r.capsule.capsule_id.as_str().to_owned())
            .collect()
    } else {
        vec![format!("footage-query:{suffix}")]
    };
    let plan = AgentQueryPlan::compile(
        format!("query-plan:{suffix}"),
        mission_id.clone(),
        session_id.clone(),
        &basis,
        "AOP-005",
        scope,
        vec!["taint:structured-operator-input".to_owned()],
        snapshot.anchor.clone(),
        request.filter.description(),
        targets,
        vec!["sensor_capsule".to_owned(), "event_revision".to_owned()],
        vec![crate::agent_query::CAPABILITY_QUERY.to_owned()],
        vec!["metadata_only".to_owned()],
        QueryCompletenessRequested::Bounded,
        allowance,
        vec![interpretation],
        "interpretation:retained-file-capsule-metadata",
        allowance,
        AgentView::Case.id(),
        snapshot.latest_evidence_time.0,
    )?;
    let mut e = CanonicalEncoder::new();
    e.text("fss.agent_footage.selection.v1");
    e.digest(scope);
    e.digest(plan.plan_digest());
    e.u64(other_adapter_imports as u64);
    e.u64(ordered.len() as u64);
    for row in &ordered {
        e.digest(row.row_digest());
    }
    let selection_witness = ContentDigest::sha256(&e.finish());
    let entries = selected
        .iter()
        .enumerate()
        .map(|(i, r)| ContinuationEntry::new(i as u64, "sensor_capsule", r.row_digest(), true))
        .collect::<Result<Vec<_>, _>>()?;
    let issued_at = snapshot.latest_evidence_time;
    let expires_at = TimestampNs(
        issued_at
            .0
            .checked_add(crate::agent_query::QUERY_CURSOR_LIFETIME_NS)
            .ok_or(FootageQueryError::InvalidRequest(
                "footage evidence clock cannot represent cursor expiry",
            ))?,
    );
    let stream = ContinuationStream::publish(ContinuationStreamPublishParams {
        stream_id: format!("footage:{suffix}"),
        scope: ContinuationScope::Investigation,
        contract_basis: basis,
        session_id: session_id.clone(),
        view_id: AgentView::Case.id().to_owned(),
        anchor: snapshot.anchor.clone(),
        entries,
        page_size: request.max_entries,
        selection_witness,
        issued_at,
        expires_at,
    })?;
    let cursor = match &request.continuation {
        None => stream.initial_cursor()?,
        Some(token) => stream.cursor_for_token(token, issued_at)?,
    };
    let page = stream.read_page(&cursor, issued_at)?;
    page.verify()?;
    let mut rows = Vec::with_capacity(page.entries.len());
    for entry in &page.entries {
        let row = usize::try_from(entry.sequence)
            .ok()
            .and_then(|i| selected.get(i))
            .filter(|r| r.row_digest() == entry.payload_digest)
            .ok_or(ContinuationError::OutOfRange)?;
        rows.push((**row).clone());
    }
    let mut e = CanonicalEncoder::new();
    e.text("fss.agent_footage.request.v1");
    e.digest(scope);
    e.digest(cursor.cursor_digest);
    let request_digest = ContentDigest::sha256(&e.finish());
    let mut e = CanonicalEncoder::new();
    let analysis = page_analysis(&snapshot.events, &rows);
    e.text("fss.agent_footage.decision.v3");
    e.digest(request_digest);
    e.digest(selection_witness);
    e.digest(admission.receipt_digest());
    e.u64(rows.len() as u64);
    for row in &rows {
        e.digest(row.row_digest());
    }
    let complete_links = analysis.complete_links();
    e.bool(complete_links.is_some());
    if let Some(links) = complete_links {
        e.u64(links.len() as u64);
        for link in links {
            e.digest(link.event_root);
            e.digest(link.revision_digest);
            e.u64(link.edge_index as u64);
        }
    }
    e.bool(page.next_cursor.is_some());
    if let Some(next) = &page.next_cursor {
        e.digest(next.cursor_digest);
    }
    let decision_digest = ContentDigest::sha256(&e.finish());
    Ok(DeploymentFootageQuery {
        filter: request.filter.clone(),
        analysis,
        snapshot,
        plan,
        admission,
        anchor_token,
        request_digest,
        selection_witness,
        decision_digest,
        session_id,
        mission_id,
        scanned_capsules: ordered.len(),
        matched_capsules: selected.len(),
        metadata_gaps,
        other_adapter_imports,
        cursor,
        page,
        rows,
        metadata_bytes_read: 0,
        metadata_objects_read: 0,
    })
}
