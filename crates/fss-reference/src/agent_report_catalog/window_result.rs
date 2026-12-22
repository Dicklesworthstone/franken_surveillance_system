#![forbid(unsafe_code)]
//! Versioned native continuation over a verified compact observer declaration index.

use fss_core::{
    AgentQueryPlan, AgentView, ContinuationCursor, ContinuationCursorPublishParams,
    ContinuationEntry, ContinuationPage, ContinuationScope, MissionId, QueryCompletenessRequested,
    QueryInterpretation, QueryReadReceipt, SessionId, TimestampNs, admit_query_read,
    reference_contract_basis,
};

use super::*;
use crate::agent_follow::snapshot_anchor_token;
use crate::agent_orient::DeploymentSnapshot;
use crate::retained_source::RetainedReadUsage;

/// A fully verified selection and native cursor, before hydrating its one output page.
/// No vector of rendered rows or `ContinuationEntry` values is retained for the full history.
pub(super) struct WindowPlan {
    snapshot: DeploymentSnapshot,
    request: ReportCatalogRequest,
    plan: AgentQueryPlan,
    admission: QueryReadReceipt,
    scope: ContentDigest,
    selection_witness: ContentDigest,
    session_id: SessionId,
    mission_id: MissionId,
    scanned: usize,
    matched: usize,
    cursor: ContinuationCursor,
}

impl WindowPlan {
    #[allow(clippy::result_large_err, clippy::too_many_arguments)]
    pub(super) fn new(
        snapshot: DeploymentSnapshot,
        request: &ReportCatalogRequest,
        limits: &ReportCatalogLimits,
        verified_index: ContentDigest,
        scanned: usize,
        matched: usize,
        admit: &impl Fn() -> Result<(), ReportCatalogError>,
    ) -> Result<Self, ReportCatalogError> {
        let anchor_token = snapshot_anchor_token(&snapshot);
        let basis = reference_contract_basis();
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.agent_report_catalog.observer_window.scope.v1");
        basis.encode_canonical(&mut encoder);
        encoder.text(&anchor_token);
        request.principal.encode_canonical(&mut encoder);
        request.filter.encode_canonical(&mut encoder);
        encoder.u32(request.max_entries);
        for value in [
            limits.max_reports,
            limits.max_objects,
            limits.read.max_read_bytes,
            limits.read.max_read_objects,
            limits.read.snapshot.max_layout_bytes,
            limits.read.snapshot.max_journal_bytes,
            limits.read.snapshot.max_object_bytes,
            limits.read.snapshot.max_events,
            limits.read.snapshot.max_revisions_per_event,
        ] {
            encoder.u64(value as u64);
        }
        let scope = ContentDigest::sha256(
            &encoder
                .finish_checked()
                .map_err(|_| ReportCatalogError::Contract)?,
        );
        let suffix = hex(scope);
        let session_id = SessionId::parse(format!("session:observer-catalog-window:{suffix}"))
            .map_err(|_| ReportCatalogError::Contract)?;
        let mission_id = MissionId::parse(format!("mission:observer-catalog-window:{suffix}"))
            .map_err(|_| ReportCatalogError::Contract)?;
        let allowance = limits.allowance()?;
        let admission = admit_query_read(
            &basis,
            &snapshot.anchor,
            "query",
            request.max_entries,
            allowance,
        )
        .map_err(|_| ReportCatalogError::Contract)?;
        let interpretation_id = "interpretation:observer-metadata-window";
        let interpretation = QueryInterpretation::new(
            interpretation_id,
            request.filter.window_description(),
            true,
            true,
            None,
        )
        .map_err(|_| ReportCatalogError::Contract)?;
        let plan = AgentQueryPlan::compile(
            format!("query-plan:observer-window:{suffix}"),
            mission_id.clone(),
            session_id.clone(),
            &basis,
            "AOP-005",
            scope,
            vec!["taint:structured-operator-input".to_owned()],
            snapshot.anchor.clone(),
            request.filter.window_description(),
            vec![format!("observer-catalog-window:{suffix}")],
            vec![OBSERVER_EVENT_FAMILY.to_owned()],
            vec![crate::agent_query::CAPABILITY_QUERY.to_owned()],
            vec!["metadata_only".to_owned()],
            QueryCompletenessRequested::Bounded,
            allowance,
            vec![interpretation],
            interpretation_id,
            allowance,
            AgentView::Case.id(),
            snapshot.latest_evidence_time.0,
        )
        .map_err(|_| ReportCatalogError::Contract)?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.agent_report_catalog.observer_window.selection.v1");
        encoder.digest(scope);
        encoder.digest(plan.plan_digest());
        encoder.digest(verified_index);
        encoder.u64(scanned as u64);
        encoder.u64(matched as u64);
        let selection_witness = ContentDigest::sha256(
            &encoder
                .finish_checked()
                .map_err(|_| ReportCatalogError::Contract)?,
        );

        // Canonical record identities, the complete lifecycle index, exact authority/effect
        // anchor and projection version determine the whole ordered metadata stream. Its
        // commitment does not require allocating every rendered row or continuation entry.
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.agent_report_catalog.observer_window.stream.v1");
        encoder.digest(selection_witness);
        encoder.digest(verified_index);
        let source_digest = ContentDigest::sha256(
            &encoder
                .finish_checked()
                .map_err(|_| ReportCatalogError::Contract)?,
        );
        let issued_at = snapshot.latest_evidence_time;
        let expires_at = TimestampNs(
            issued_at
                .0
                .checked_add(crate::agent_query::QUERY_CURSOR_LIFETIME_NS)
                .ok_or(ReportCatalogError::InvalidRequest(
                    "report evidence clock cannot represent cursor expiry",
                ))?,
        );
        let mut cursor = ContinuationCursor::publish(ContinuationCursorPublishParams {
            scope: ContinuationScope::Investigation,
            stream_id: format!("observer-catalog-window:{suffix}"),
            contract_basis: basis,
            session_id: session_id.clone(),
            view_id: AgentView::Case.id().to_owned(),
            basis_anchor: snapshot.anchor.clone(),
            resume_anchor: snapshot.anchor.clone(),
            source_digest,
            position: 0,
            upper_bound: matched as u64,
            selection_witness,
            predecessor_digest: None,
            issued_at,
            expires_at,
        })
        .map_err(ReportCatalogError::Continuation)?;
        if let Some(token) = &request.continuation {
            // Reconstruct only the native predecessor chain. Arbitrary offsets and foreign
            // tokens are refused; no earlier result page is hydrated. Work remains bounded
            // by the completely verified match count and checks live admission each step.
            loop {
                admit()?;
                cursor
                    .validate_at(issued_at)
                    .map_err(ReportCatalogError::Continuation)?;
                if cursor.token() == token {
                    break;
                }
                let next = cursor
                    .position
                    .saturating_add(u64::from(request.max_entries));
                if next >= cursor.upper_bound {
                    return Err(ReportCatalogError::Continuation(
                        ContinuationError::WrongStream,
                    ));
                }
                cursor = cursor
                    .advance(
                        next,
                        snapshot.anchor.clone(),
                        selection_witness,
                        issued_at,
                        expires_at,
                    )
                    .map_err(ReportCatalogError::Continuation)?;
            }
        }
        Ok(Self {
            snapshot,
            request: request.clone(),
            plan,
            admission,
            scope,
            selection_witness,
            session_id,
            mission_id,
            scanned,
            matched,
            cursor,
        })
    }

    pub(super) fn position(&self) -> u64 {
        self.cursor.position
    }

    pub(super) fn row_count(&self) -> usize {
        (self.cursor.upper_bound - self.cursor.position).min(u64::from(self.request.max_entries))
            as usize
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn finish(
        self,
        rows: Vec<ReportCatalogRow>,
    ) -> Result<DeploymentReportCatalogQuery, ReportCatalogError> {
        if rows.len() != self.row_count()
            || rows.iter().any(|row| {
                row.family != ReportCatalogFamily::ObserverEvent
                    || !self.request.filter.matches(row)
            })
            || !rows
                .windows(2)
                .all(|pair| pair[0].report_digest < pair[1].report_digest)
        {
            return Err(ReportCatalogError::InvalidRecord);
        }
        let entries = rows
            .iter()
            .enumerate()
            .map(|(offset, row)| {
                ContinuationEntry::new(
                    self.cursor.position + offset as u64,
                    row.family.as_str(),
                    row.row_digest(),
                    true,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(ReportCatalogError::Continuation)?;
        let end = self.cursor.position + rows.len() as u64;
        let next_cursor = if end < self.cursor.upper_bound {
            Some(
                self.cursor
                    .advance(
                        end,
                        self.snapshot.anchor.clone(),
                        self.selection_witness,
                        self.cursor.issued_at,
                        self.cursor.expires_at,
                    )
                    .map_err(ReportCatalogError::Continuation)?,
            )
        } else {
            None
        };
        let mut page = ContinuationPage {
            stream_id: self.cursor.stream_id.clone(),
            cursor_digest: self.cursor.cursor_digest,
            entries,
            next_cursor,
            page_digest: ContentDigest::sha256(b"unpublished-observer-catalog-window-page"),
        };
        page.page_digest = page.computed_digest();
        page.verify().map_err(ReportCatalogError::Continuation)?;
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.agent_report_catalog.observer_window.request.v1");
        encoder.digest(self.scope);
        encoder.digest(self.cursor.cursor_digest);
        let request_digest = ContentDigest::sha256(
            &encoder
                .finish_checked()
                .map_err(|_| ReportCatalogError::Contract)?,
        );
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.agent_report_catalog.observer_window.decision.v1");
        encoder.digest(request_digest);
        encoder.digest(self.selection_witness);
        encoder.digest(self.admission.receipt_digest());
        encoder.digest(page.page_digest);
        let decision_digest = ContentDigest::sha256(
            &encoder
                .finish_checked()
                .map_err(|_| ReportCatalogError::Contract)?,
        );
        Ok(DeploymentReportCatalogQuery {
            filter: self.request.filter,
            windowed_observer: true,
            withdrawn_beats: 0,
            anchor_token: snapshot_anchor_token(&self.snapshot),
            snapshot: self.snapshot,
            plan: self.plan,
            admission: self.admission,
            request_digest,
            selection_witness: self.selection_witness,
            decision_digest,
            session_id: self.session_id,
            mission_id: self.mission_id,
            scanned_reports: self.scanned,
            matched_reports: self.matched,
            cursor: self.cursor,
            page,
            rows,
            read_usage: RetainedReadUsage::default(),
        })
    }
}
