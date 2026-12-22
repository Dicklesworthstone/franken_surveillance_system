#![forbid(unsafe_code)]
//! Independent two-row complete-mode vectors for the two published query wordings.
//! No calls to the catalog's description, compilation or cursor recovery routines.

use super::{ReportCatalogLimits, SITE, Test};
use fss_core::{
    AgentQueryPlan, AgentView, CanonicalEncoder, ContentDigest, ContinuationCursor,
    ContinuationEntry, ContinuationScope, ContinuationStream, ContinuationStreamPublishParams,
    LedgerAnchor, MissionId, QueryCompletenessRequested, QueryInterpretation, SessionId,
    TimestampNs, reference_contract_basis,
};
use fss_reference::agent_report_catalog::DeploymentReportCatalogQuery;

const BEFORE: &str = "Retained report metadata; family=any; model receipts are limited to native object:model-run declarations; closed declared source-native overlap [unbounded,unbounded]; source availability, reconstruction and QSR eligibility remain unknown";
const AFTER: &str = "Retained report metadata; family=any; observer history requires explicit observer_event selection and a separate complete index of at most 4096 records; model receipts are limited to native object:model-run declarations; closed declared source-native overlap [unbounded,unbounded]; observer answer content is withheld; source availability, reconstruction and QSR eligibility remain unknown";

pub(super) fn page_two(
    first: &DeploymentReportCatalogQuery,
    second: &DeploymentReportCatalogQuery,
) -> Test<[ContinuationCursor; 2]> {
    assert_eq!(first.anchor_token, second.anchor_token);
    let rows = [&first.rows[0], &second.rows[0]];
    let fixture = Selection {
        anchor: first.snapshot.anchor.clone(),
        issued: first.snapshot.latest_evidence_time,
        scope: first.plan.original_text_digest(),
        reports: rows.map(|r| r.report_digest),
        rows: rows.map(|r| r.row_digest()),
    };
    Ok([fixture.cursor(BEFORE)?, fixture.cursor(AFTER)?])
}

struct Selection {
    anchor: LedgerAnchor,
    issued: TimestampNs,
    scope: ContentDigest,
    reports: [ContentDigest; 2],
    rows: [ContentDigest; 2],
}

impl Selection {
    fn cursor(&self, wording: &str) -> Test<ContinuationCursor> {
        let basis = reference_contract_basis();
        let families = [
            "package_detection_record",
            "package_zone_report",
            "model_invocation_receipt",
        ];
        let hex = |digest: ContentDigest| digest.to_text()["sha256:".len()..].to_owned();
        let suffix = hex(self.scope);
        let session_id = SessionId::parse(format!("session:report-catalog:{suffix}"))?;
        let budget = ReportCatalogLimits::default().allowance()?;
        let meaning = "interpretation:retained-report-metadata";
        let plan = AgentQueryPlan::compile(
            format!("query-plan:{suffix}"),
            MissionId::parse(format!("mission:report-catalog:{suffix}"))?,
            session_id.clone(),
            &basis,
            "AOP-005",
            self.scope,
            vec!["taint:structured-operator-input".into()],
            self.anchor.clone(),
            wording,
            families
                .iter()
                .zip(self.reports)
                .map(|(family, report)| format!("report:{family}:{}", hex(report)))
                .collect(),
            families.map(String::from).to_vec(),
            vec!["CAP-AGENT-QUERY-001".into()],
            vec!["metadata_only".into()],
            QueryCompletenessRequested::Bounded,
            budget,
            vec![QueryInterpretation::new(
                meaning, wording, true, true, None,
            )?],
            meaning,
            budget,
            AgentView::Case.id(),
            self.issued.0,
        )?;
        let mut bytes = CanonicalEncoder::new();
        bytes.text("fss.agent_report_catalog.selection.v1");
        bytes.digest(self.scope);
        bytes.digest(plan.plan_digest());
        bytes.u64(2);
        bytes.digest(self.rows[0]);
        bytes.digest(self.rows[1]);
        let stream = ContinuationStream::publish(ContinuationStreamPublishParams {
            stream_id: format!("report-catalog:{suffix}"),
            scope: ContinuationScope::Investigation,
            contract_basis: basis,
            session_id,
            view_id: AgentView::Case.id().into(),
            anchor: self.anchor.clone(),
            entries: vec![
                ContinuationEntry::new(0, families[0], self.rows[0], true)?,
                ContinuationEntry::new(1, families[1], self.rows[1], true)?,
            ],
            page_size: 1,
            selection_witness: ContentDigest::sha256(&bytes.finish()),
            issued_at: self.issued,
            expires_at: TimestampNs(self.issued.0 + 3_600_000_000_000),
        })?;
        Ok(stream
            .read_page(&stream.initial_cursor()?, self.issued)?
            .next_cursor
            .ok_or("v1 page boundary")?)
    }
}

#[test]
fn original_complete_cursor_bytes_for_both_plan_wordings() -> Test {
    // Pinned inputs from the original two-reader run. Separate the exact
    // byte vectors from the deployment produced by the live ingestion test.
    let fixture = Selection {
        anchor: LedgerAnchor {
            commit_sequence: 9,
            state_root: ContentDigest::parse(
                "sha256:df3f820160463d22a923a54edb7c93f0a4d21a7d9bf55aaf96a2fdfa6b60335e",
            )?,
            ..LedgerAnchor::genesis(SITE)
        },
        issued: TimestampNs(1_201_000_000),
        scope: ContentDigest::parse(
            "sha256:df6cb6f7d68f96b3cbb972208824d2d750b25ba7422ab0d63f752b9aa7907da7",
        )?,
        reports: [
            ContentDigest::parse(
                "sha256:c948db1f0718345db491aa82e6affc11e4e5baf728fcea90abc017fe42ed84a3",
            )?,
            ContentDigest::parse(
                "sha256:4f779b9a8007db8498622570ad54c0d634ffe111dc0ecae5d497d9ab89551730",
            )?,
        ],
        rows: [
            ContentDigest::parse(
                "sha256:e9fb55022a82a85e391c5959f732bd3e09d95af24f68abaa276a6bde4473000e",
            )?,
            ContentDigest::parse(
                "sha256:414d9ce5ade3f6294bb73afb4e4822bef05a98292eba299378be992451a72488",
            )?,
        ],
    };
    assert_eq!(
        fixture.cursor(BEFORE)?.token(),
        "continuation:sha256:04e210c1b063c1f7fc4c573a4797577cc264c844ef36b8db480c75440372c786"
    );
    assert_eq!(
        fixture.cursor(AFTER)?.token(),
        "continuation:sha256:4c9366da70b229773475fd66f74bf723d2acf26a56a14a894c6beb09d137987c"
    );
    Ok(())
}
