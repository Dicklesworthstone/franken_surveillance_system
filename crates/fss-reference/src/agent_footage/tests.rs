#![forbid(unsafe_code)]

use super::*;
use crate::deletion::{approval_digest, commit_deletion, plan_deletion};
use crate::ingest::{FileFormatHint, FileIngestAdapter, FileIngestReceipt, FileIngestRequest};
use crate::{DeploymentLimits, ReferenceDeployment, ReplayCx, ReplayIoAuthority};
use fss_core::{
    BudgetVector, ClockBasis, ContextAuthority, OperationId, RootAuthoritySpec, TimestampNs,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SITE: &str = "site:footage-query";
static NEXT: AtomicU64 = AtomicU64::new(0);
fn directory(label: &str) -> TestResult<PathBuf> {
    let root = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!(
            "fss-footage-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&root)?;
    Ok(root)
}
fn cx(root: &Path) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:footage-query".to_owned(),
        operation_id: OperationId::parse("operation:footage-query")?,
        principal: "operator:footage-query".to_owned(),
        capabilities: vec![
            crate::ADP_FILE_ROW_ID.to_owned(),
            crate::ADP_REPLAY_ROW_ID.to_owned(),
        ],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"footage-query-test"),
        generation: 1,
    })?;
    Ok(ReplayCx::new(ReplayIoAuthority::from_context_authority(
        &authority,
        root.to_path_buf(),
    )?))
}
fn input() -> TestResult<FileIngestRequest> {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or("repo unavailable")?;
    Ok(FileIngestRequest::new(
        repo.join("tests/fixtures/media/h264/clean.264"),
        SensorId::parse("sensor:footage-camera")?,
        StreamId::parse("stream:footage-main")?,
    )
    .with_format_hint(FileFormatHint::AnnexB)
    .with_receive_time(TimestampNs(2_000_000_000)))
}
fn fixture(label: &str) -> TestResult<(PathBuf, FileIngestReceipt)> {
    let root = directory(label)?;
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    let receipt = FileIngestAdapter::ingest(input()?, &context, &mut deployment)?;
    drop(deployment);
    Ok((root, receipt))
}
fn request() -> TestResult<FootageQueryRequest> {
    Ok(FootageQueryRequest {
        filter: FootageQueryFilter::default(),
        principal: PrincipalId::parse("principal:footage-operator")?,
        max_entries: 2,
        expected_anchor: None,
        continuation: None,
    })
}
fn query(
    root: &Path,
    request: &FootageQueryRequest,
) -> Result<DeploymentFootageQuery, FootageQueryError> {
    query_footage(root, request, &FootageQueryLimits::default(), &mut |_| true)
}
fn bytes(root: &Path) -> TestResult<BTreeMap<PathBuf, Vec<u8>>> {
    fn walk(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) -> TestResult {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            if entry.file_type()?.is_dir() {
                walk(root, &p, out)?;
            } else if entry.file_type()?.is_file() {
                out.insert(p.strip_prefix(root)?.to_path_buf(), fs::read(p)?);
            }
        }
        Ok(())
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out)?;
    Ok(out)
}
fn spool_path(root: &Path, digest: ContentDigest) -> PathBuf {
    root.join("objects/spool/objects").join(
        digest
            .to_text()
            .split_once(':')
            .map_or(String::new(), |(_, h)| h.to_owned()),
    )
}

#[test]
fn paged_read_is_deterministic_exact_and_never_writes_or_claims_payload_availability() -> TestResult
{
    let (root, receipt) = fixture("pages")?;
    let before = bytes(&root)?;
    let mut req = request()?;
    let first = query(&root, &req)?;
    let same = query(&root, &req)?;
    assert_eq!(first, same);
    assert!(!first.snapshot.doctor_inspected);
    assert_eq!(first.scanned_capsules, receipt.capsule_count);
    assert_eq!(first.rows.len(), 2);
    assert_eq!(first.rows[0].capsule, receipt.capsules[0]);
    assert_eq!(first.rows[0].import_identity, receipt.import_identity);
    assert_eq!(first.rows[0].capsule.clock_basis, ClockBasis::Estimated);
    assert_eq!(first.rows[0].capture_time_label, "unknown");
    assert_eq!(first.rows[0].adapter_id, crate::ingest::ADP_FILE_ROW_ID);
    assert_eq!(
        first.rows[0].adapter_generation,
        crate::ingest::ADP_FILE_GENERATION,
    );
    assert_eq!(first.rows[0].declared_origin_digest, None);
    assert!(first.metadata_bytes_read > first.snapshot.bytes_read);
    assert!(
        first
            .epistemic()
            .propositions
            .iter()
            .any(|p| p.statement.contains("source_payload_availability=unknown"))
    );
    req.expected_anchor =
        Some(AnchorToken::parse(&first.anchor_token).ok_or("invalid issued anchor")?);
    let mut seen = first
        .rows
        .iter()
        .map(FootageQueryRow::row_digest)
        .collect::<Vec<_>>();
    let mut next = first.page.next_cursor;
    while let Some(cursor) = next {
        req.continuation = Some(cursor.token().to_owned());
        let page = query(&root, &req)?;
        assert_eq!(page.selection_witness, same.selection_witness);
        seen.extend(page.rows.iter().map(FootageQueryRow::row_digest));
        next = page.page.next_cursor;
    }
    assert_eq!(seen.len(), receipt.capsule_count);
    let unique: std::collections::BTreeSet<_> = seen.iter().copied().collect();
    assert_eq!(unique.len(), seen.len());
    assert_eq!(bytes(&root)?, before);
    Ok(())
}

#[test]
fn footage_pages_link_only_explicit_capsule_edges_from_committed_analysis() -> TestResult {
    use fss_core::{
        DecisionPath, EventEvidence, EventHypothesis, EventId, EventKind, EventState,
        EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval,
    };

    let (root, _) = fixture("analysis-links")?;
    let mut req = request()?;
    req.max_entries = 1;
    let first = query(&root, &req)?;
    let row = &first.rows[0];
    let edge = EventEvidence {
        digest: ContentDigest::sha256(b"analysis-evidence"),
        class: EvidenceClass::Derived,
        failure_domain: "sensor:footage-camera".to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::Contradicts,
        capsule_digest: Some(row.capsule_digest),
        identity_digest: None,
    };
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: EventId::parse("event:footage:analysis")?,
        revision: 1,
        supersedes: None,
        state: EventState::Hypothesized,
        kind: EventKind::UnknownPresence,
        interval: row.capsule.capture,
        uncertainty_reason: None,
        zone_ids: Vec::new(),
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.0, 1.0)?,
        evidence: vec![
            edge.clone(),
            // An equal generic digest, with no typed capsule reference, is insufficient.
            EventEvidence {
                digest: row.capsule_digest,
                capsule_digest: None,
                ..edge
            },
        ],
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"policy"),
            fingerprint: ContentDigest::sha256(b"hold"),
            abstained: true,
            abstention_reason: Some("fixture hypothesis".to_owned()),
        },
    };
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    deployment.publish_event(
        &crate::ReferencePolicyDecision {
            event,
            action: crate::ReferencePolicyAction::Hold,
        },
        &context,
    )?;
    drop(deployment);
    let result = query(&root, &req)?;
    let epistemic = result.epistemic();
    let links: Vec<_> = epistemic
        .propositions
        .iter()
        .filter(|p| p.id.starts_with("claim:footage:analysis:"))
        .collect();
    assert_eq!(links.len(), 1);
    assert!(
        links[0]
            .statement
            .contains("event_id=event:footage:analysis")
    );
    assert!(links[0].statement.contains("relation=contradicts"));
    assert!(links[0].evidence.contains(&row.capsule_digest.to_text()));
    req.continuation = Some(
        result
            .page
            .next_cursor
            .as_ref()
            .ok_or("second page")?
            .token()
            .to_owned(),
    );
    assert!(
        !query(&root, &req)?
            .epistemic()
            .propositions
            .iter()
            .any(|p| p.id.starts_with("claim:footage:analysis:"))
    );

    // The optional analysis projection may overflow on one capsule. Supplying a prefix
    // could hide a contradiction. Keep the verified footage handle and withhold all links.
    let retained = result
        .snapshot
        .events
        .first()
        .ok_or("retained event")?
        .clone();
    let mut snapshot = result.snapshot.clone();
    let mut crowded = retained;
    let edge = crowded.event.evidence[0].clone();
    crowded.event.evidence = (0..=super::result::MAX_ANALYSIS_LINKS)
        .map(|index| EventEvidence {
            digest: ContentDigest::sha256(&index.to_le_bytes()),
            ..edge.clone()
        })
        .collect();
    snapshot.events = vec![crowded];
    req.continuation = None;
    let overflow = super::result::compile(
        snapshot.clone(),
        &req,
        &FootageQueryLimits::default(),
        result.rows.clone(),
        0,
    )?;
    assert_eq!(overflow.rows, result.rows);
    let facts = overflow.epistemic();
    assert!(
        !facts
            .propositions
            .iter()
            .any(|p| p.id.starts_with("claim:footage:analysis:"))
    );
    assert!(
        facts
            .propositions
            .iter()
            .any(|p| p.id == "claim:footage:analysis-index"
                && p.state == fss_core::KnowledgeState::Unknown
                && p.statement.contains("analysis_links_over_budget"))
    );
    assert!(
        overflow
            .coverage()
            .omission_reasons
            .iter()
            .any(|r| r.contains("analysis_links_over_budget"))
    );
    assert_eq!(overflow.coverage().omitted_count, 0);
    snapshot.events.clear();
    let empty = super::result::compile(
        snapshot,
        &req,
        &FootageQueryLimits::default(),
        result.rows,
        0,
    )?;
    assert_ne!(overflow.decision_digest, empty.decision_digest);
    Ok(())
}

#[test]
fn row_identity_binds_adapter_generation_and_declared_origin_without_source_reads() -> TestResult {
    let (root, _) = fixture("adapter-identity")?;
    let result = query(&root, &request()?)?;
    let row = result.rows.first().ok_or("fixture capsule")?;
    let expected = row.row_digest();
    let mut changed = row.clone();
    changed.adapter_id = "ADP-RTSP-REPLAY-ARCHIVE-001".to_owned();
    assert_ne!(changed.row_digest(), expected);
    let mut changed = row.clone();
    changed.adapter_generation.push_str(":other");
    assert_ne!(changed.row_digest(), expected);
    let mut changed = row.clone();
    changed.declared_origin_digest = Some(ContentDigest::sha256(b"declared origin"));
    assert_ne!(changed.row_digest(), expected);
    assert!(result.epistemic().propositions.iter().any(|p| {
        p.statement
            .contains("adapter_origin_verification=not_performed")
            && p.statement
                .contains("declared_origin_digest=not_applicable")
    }));
    Ok(())
}

#[test]
fn conjunctive_source_native_overlap_keeps_unknown_windows_and_empty_is_not_absence() -> TestResult
{
    let (root, receipt) = fixture("filters")?;
    let mut req = request()?;
    req.filter.sensor = Some(SensorId::parse("sensor:footage-camera")?);
    req.filter.stream = Some(StreamId::parse("stream:footage-main")?);
    req.filter.from_ns = Some(2_000_000_000);
    req.filter.through_ns = Some(2_000_000_000);
    let result = query(&root, &req)?;
    assert_eq!(result.matched_capsules, receipt.capsule_count);
    assert_eq!(result.metadata_gaps, Some(vec![]));
    assert!(result.page.next_cursor.is_some());
    req.continuation = result
        .page
        .next_cursor
        .as_ref()
        .map(|c| c.token().to_owned());
    let second = query(&root, &req)?;
    assert_eq!(second.metadata_gaps, result.metadata_gaps);
    req.continuation = None;
    req.filter.from_ns = Some(2_000_000_001);
    req.filter.through_ns = Some(2_000_000_010);
    let gap = query(&root, &req)?;
    let expected_gap = 2_000_000_001..=2_000_000_010;
    assert_eq!(
        gap.metadata_gaps.as_deref(),
        Some(std::slice::from_ref(&expected_gap))
    );
    let epistemic = gap.epistemic();
    assert!(epistemic.propositions.iter().any(|p| {
        p.id == "claim:footage:metadata-gap:0"
            && p.state == fss_core::KnowledgeState::NotObservable
            && p.evidence == [gap.selection_witness.to_text()]
            && p.statement
                .contains("reason=no_overlapping_admitted_capsule_metadata")
    }));
    req.filter.from_ns = Some(2_000_000_001);
    req.filter.through_ns = None;
    let empty = query(&root, &req)?;
    assert!(empty.rows.is_empty());
    assert!(empty.metadata_gaps.is_none());
    assert!(
        empty
            .epistemic()
            .propositions
            .iter()
            .any(|p| p.state == fss_core::KnowledgeState::Unknown)
    );
    assert_eq!(empty.coverage().stop_reason, "committed_index_exhausted");
    req.filter.from_ns = None;
    req.filter.stream = Some(StreamId::parse("stream:other")?);
    assert_eq!(query(&root, &req)?.matched_capsules, 0);
    req.filter.from_ns = Some(9);
    req.filter.through_ns = Some(8);
    assert!(matches!(
        query(&root, &req),
        Err(FootageQueryError::InvalidRequest(_))
    ));
    Ok(())
}

#[test]
fn complete_metadata_gap_complement_handles_nanosecond_edges_and_refuses_fragment_overflow()
-> TestResult {
    use super::result::metadata_gaps;

    let gaps = metadata_gaps(-4, 12, vec![(9, 10), (-20, -3), (6, 7), (6, 8), (0, 0)])?;
    assert_eq!(gaps, vec![-2..=-1, 1..=5, 11..=12]);
    assert_eq!(
        metadata_gaps(i128::MIN, i128::MAX, vec![])?,
        vec![i128::MIN..=i128::MAX]
    );
    assert_eq!(
        metadata_gaps(i128::MIN, i128::MAX, vec![(i128::MIN, -1), (1, i128::MAX)])?,
        vec![0..=0],
    );
    let alternating: Vec<_> = (1..64).step_by(2).map(|t| (t, t)).collect();
    assert_eq!(
        metadata_gaps(0, 63, alternating.clone())?.len(),
        MAX_FOOTAGE_WINDOW_GAPS
    );
    assert!(matches!(
        metadata_gaps(0, 64, alternating),
        Err(FootageQueryError::OverBudget)
    ));
    Ok(())
}

#[test]
fn native_cursor_binds_principal_filter_page_size_and_exact_anchor() -> TestResult {
    let (root, _) = fixture("cursor")?;
    let first = query(&root, &request()?)?;
    let mut req = request()?;
    req.continuation = Some(
        first
            .page
            .next_cursor
            .ok_or("next page missing")?
            .token()
            .to_owned(),
    );
    req.principal = PrincipalId::parse("principal:different")?;
    assert!(matches!(
        query(&root, &req),
        Err(FootageQueryError::Continuation(_))
    ));
    req = request()?;
    req.expected_anchor =
        Some(AnchorToken::parse(&first.anchor_token).ok_or("invalid issued anchor")?);
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    let mut another = input()?;
    another.sensor_id = SensorId::parse("sensor:second")?;
    FileIngestAdapter::ingest(another, &context, &mut deployment)?;
    drop(deployment);
    assert!(matches!(
        query(&root, &req),
        Err(FootageQueryError::AnchorChanged)
    ));
    Ok(())
}

#[test]
fn source_payload_removal_is_not_hydrated_or_misreported_as_payload_availability() -> TestResult {
    let (root, receipt) = fixture("source-unavailable")?;
    let baseline = query(&root, &request()?)?;
    for digest in &receipt.manifest.ordered_chunks {
        fs::write(spool_path(&root, *digest), b"corrupt source payload")?;
    }
    let before = bytes(&root)?;
    let result = query(&root, &request()?)?;
    assert_eq!(result.rows, baseline.rows);
    assert_eq!(result.selection_witness, baseline.selection_witness);
    assert!(
        result
            .epistemic()
            .propositions
            .iter()
            .any(|p| p.statement.contains("source_payload_availability=unknown"))
    );
    assert_eq!(before, bytes(&root)?);
    for digest in &receipt.manifest.ordered_chunks {
        fs::remove_file(spool_path(&root, *digest))?;
    }
    assert_eq!(query(&root, &request()?)?.rows, baseline.rows);
    Ok(())
}

#[test]
fn corrupted_capsule_refuses_even_when_filter_would_exclude_it() -> TestResult {
    let (root, _) = fixture("corrupt-capsule")?;
    let selected = query(&root, &request()?)?;
    fs::write(
        spool_path(&root, selected.rows[0].capsule_digest),
        b"corrupt metadata",
    )?;
    let mut req = request()?;
    req.filter.sensor = Some(SensorId::parse("sensor:absent")?);
    assert!(query(&root, &req).is_err());
    Ok(())
}

#[test]
fn incomplete_imports_and_committed_deletions_are_excluded_without_recovery() -> TestResult {
    let root = directory("incomplete")?;
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    context
        .set_cancel_at_checkpoint_occurrence(crate::ingest::file_adapter::STAGE_COMMIT_MANIFEST, 1);
    assert!(FileIngestAdapter::ingest(input()?, &context, &mut deployment).is_err());
    drop(deployment);
    let before = bytes(&root)?;
    assert!(query(&root, &request()?)?.rows.is_empty());
    assert_eq!(before, bytes(&root)?);
    let (root, receipt) = fixture("deleted")?;
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    let plan = plan_deletion(&deployment, receipt.import_identity, &context)?;
    assert!(plan.blockers.is_empty());
    let digest = plan.digest()?;
    let approval = approval_digest(digest, SITE, "operator:footage-query")?;
    commit_deletion(
        &mut deployment,
        digest,
        approval,
        "operator:footage-query",
        &context,
    )?;
    drop(deployment);
    let before = bytes(&root)?;
    assert!(query(&root, &request()?)?.rows.is_empty());
    assert_eq!(before, bytes(&root)?);
    Ok(())
}

#[test]
fn shared_budgets_cancellation_and_local_tombstone_races_fail_closed() -> TestResult {
    let (root, _) = fixture("limits-race")?;
    let req = request()?;
    let limits = FootageQueryLimits {
        max_metadata_bytes: 16,
        ..FootageQueryLimits::default()
    };
    assert!(matches!(
        query_footage(&root, &req, &limits, &mut |_| true),
        Err(FootageQueryError::OverBudget)
    ));
    assert!(matches!(
        query_footage(&root, &req, &FootageQueryLimits::default(), &mut |s| s
            != "footage:capsule"),
        Err(FootageQueryError::Cancelled)
    ));
    let row = query(&root, &req)?.rows.remove(0);
    let marker = root.join("objects/tombstones").join(format!(
        "{}.tomb",
        row.capsule_digest.to_text().replacen(':', "-", 1)
    ));
    let mut inserted = false;
    let result = query_footage(&root, &req, &FootageQueryLimits::default(), &mut |stage| {
        if stage == "footage:revalidate" && !inserted {
            fs::write(&marker, b"pending deletion").expect("fixture marker write");
            inserted = true;
        }
        true
    });
    assert!(inserted);
    assert!(result.is_err());
    Ok(())
}

#[test]
fn authority_advance_during_read_refuses_the_pending_page() -> TestResult {
    for (index, target) in [
        "footage:final_head",
        "footage:tombstone_final",
        "footage:complete",
    ]
    .into_iter()
    .enumerate()
    {
        let (root, _) = fixture(&format!("head-race-{index}"))?;
        let mut changed = false;
        let mut failure = None;
        let result = query_footage(
            &root,
            &request()?,
            &FootageQueryLimits::default(),
            &mut |stage| {
                if stage == target && !changed {
                    let edit = (|| -> TestResult {
                        let context = cx(&root)?;
                        let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
                        let mut another = input()?;
                        another.sensor_id = SensorId::parse("sensor:race")?;
                        FileIngestAdapter::ingest(another, &context, &mut deployment)?;
                        Ok(())
                    })();
                    failure = edit.err();
                    changed = true;
                }
                true
            },
        );
        if let Some(error) = failure {
            return Err(error);
        }
        assert!(changed);
        assert!(matches!(result, Err(FootageQueryError::AnchorChanged)));
    }
    Ok(())
}

#[test]
fn multipart_custody_is_resolved_without_reading_source_chunks() -> TestResult {
    let root = directory("parts")?;
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open_with_limits(
        &root,
        SITE,
        DeploymentLimits {
            manifest_children_max: 8,
            ..DeploymentLimits::standard()
        },
        &context,
    )?;
    let mut input = input()?;
    input.limits.chunk_bytes = 512;
    let receipt = FileIngestAdapter::ingest(input, &context, &mut deployment)?;
    assert!(!receipt.manifest.part_roots.is_empty());
    drop(deployment);
    let result = query(&root, &request()?)?;
    assert_eq!(result.scanned_capsules, receipt.capsule_count);
    fs::write(
        spool_path(&root, receipt.manifest.part_roots[0]),
        b"corrupt part",
    )?;
    assert!(query(&root, &request()?).is_err());
    Ok(())
}

#[test]
fn final_verification_spends_the_original_allowance_without_refilling() -> TestResult {
    let (root, _) = fixture("shared-allowance")?;
    let request = request()?;
    let measured = query(&root, &request)?;
    let exact = FootageQueryLimits {
        max_metadata_bytes: measured.metadata_bytes_read as usize,
        max_metadata_objects: measured.metadata_objects_read as usize,
        ..FootageQueryLimits::default()
    };
    let exact_page = query_footage(&root, &request, &exact, &mut |_| true)?;
    assert_eq!(exact_page.rows, measured.rows);
    assert_eq!(exact_page.metadata_bytes_read, measured.metadata_bytes_read);
    assert_eq!(
        exact_page.metadata_objects_read,
        measured.metadata_objects_read
    );
    let limits = FootageQueryLimits {
        max_metadata_bytes: measured.metadata_bytes_read as usize - 1,
        ..FootageQueryLimits::default()
    };
    let result = query_footage(&root, &request, &limits, &mut |_| true);
    assert!(
        matches!(result, Err(FootageQueryError::OverBudget)),
        "{result:?}"
    );
    let limits = FootageQueryLimits {
        max_metadata_objects: measured.metadata_objects_read as usize - 1,
        ..FootageQueryLimits::default()
    };
    let result = query_footage(&root, &request, &limits, &mut |_| true);
    assert!(
        matches!(result, Err(FootageQueryError::OverBudget)),
        "{result:?}"
    );
    Ok(())
}

fn retain_test_coverage(root: &Path) -> TestResult<usize> {
    use crate::ingest::source_coverage::{
        SourceCoverageInput, build_source_coverage, retain_source_coverage,
    };

    let context = cx(root)?;
    let mut deployment = ReferenceDeployment::open(root, SITE, &context)?;
    let coverage = build_source_coverage(&SourceCoverageInput {
        basis: deployment.current_anchor().clone(),
        interval: fss_core::CaptureInterval::new(TimestampNs(1), TimestampNs(2))?,
        negative_predicate: "no_test_entry",
        authorized_domain: ["test-domain".to_owned()].into(),
        sources: Vec::new(),
    })?;
    retain_source_coverage(
        &mut deployment,
        &coverage,
        coverage.approval_digest(),
        &context,
    )?;
    Ok(coverage.to_bytes().len())
}

#[test]
fn snapshot_spool_read_preserves_the_shared_budget_refusal() -> TestResult {
    use crate::agent_orient::{DeploymentHistory, MetadataReadBudget};

    let (root, _) = fixture("snapshot-allowance")?;
    let record_bytes = retain_test_coverage(&root)?;
    let request = request()?;
    let before = bytes(&root)?;
    assert_eq!(query(&root, &request)?.snapshot.source_coverage.len(), 1);
    let defaults = FootageQueryLimits::default();
    let opening = MetadataReadBudget::default();
    DeploymentHistory::read_metadata(&root, &defaults.snapshot, &opening)?;
    let exact = usize::try_from(opening.consumed().0)? + record_bytes;
    let short = FootageQueryLimits {
        max_metadata_bytes: exact - 1,
        ..defaults
    };
    let result = query_footage(&root, &request, &short, &mut |_| true);
    assert!(
        matches!(result, Err(FootageQueryError::OverBudget)),
        "{result:?}"
    );
    let hard_bound = FootageQueryLimits {
        snapshot: crate::agent_orient::OrientLimits {
            max_object_bytes: record_bytes - 1,
            ..defaults.snapshot
        },
        ..defaults
    };
    let result = query_footage(&root, &request, &hard_bound, &mut |_| true);
    assert!(
        matches!(result, Err(FootageQueryError::Read(StatusError::Corrupt))),
        "{result:?}"
    );
    assert_eq!(bytes(&root)?, before);
    Ok(())
}

#[test]
fn initial_history_and_snapshot_reads_honor_cancellation() -> TestResult {
    let (root, _) = fixture("initial-cancel")?;
    retain_test_coverage(&root)?;
    let request = request()?;
    let limits = FootageQueryLimits::default();
    let before = bytes(&root)?;
    let first = query(&root, &request)?;
    assert_eq!(first.snapshot.source_coverage.len(), 1);
    for (cancelled_at, read_number) in [("footage:history_read", 3), ("footage:snapshot_read", 1)] {
        let mut calls = 0;
        let mut stages = Vec::new();
        let result = query_footage(&root, &request, &limits, &mut |stage| {
            stages.push(stage);
            if stage != cancelled_at {
                return true;
            }
            calls += 1;
            calls != read_number
        });
        assert!(
            matches!(result, Err(FootageQueryError::Cancelled)),
            "{cancelled_at}: {result:?}"
        );
        assert_eq!(calls, read_number);
        assert_eq!(stages.last(), Some(&cancelled_at));
        assert_eq!(bytes(&root)?, before);
    }
    let repeated = query(&root, &request)?;
    assert_eq!(repeated.decision_digest, first.decision_digest);
    assert_eq!(repeated.metadata_bytes_read, first.metadata_bytes_read);
    assert_eq!(repeated.metadata_objects_read, first.metadata_objects_read);
    Ok(())
}

#[test]
fn committed_deletion_during_final_replay_cannot_release_the_old_page() -> TestResult {
    for (index, target) in [
        "footage:final_head",
        "footage:tombstone_final",
        "footage:complete",
    ]
    .into_iter()
    .enumerate()
    {
        let (root, receipt) = fixture(&format!("deletion-race-{index}"))?;
        let mut changed = false;
        let mut failure = None;
        let result = query_footage(
            &root,
            &request()?,
            &FootageQueryLimits::default(),
            &mut |stage| {
                if stage == target && !changed {
                    let edit = (|| -> TestResult {
                        let context = cx(&root)?;
                        let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
                        let plan = plan_deletion(&deployment, receipt.import_identity, &context)?;
                        let digest = plan.digest()?;
                        let approval = approval_digest(digest, SITE, "operator:footage-query")?;
                        commit_deletion(
                            &mut deployment,
                            digest,
                            approval,
                            "operator:footage-query",
                            &context,
                        )?;
                        Ok(())
                    })();
                    failure = edit.err();
                    changed = true;
                }
                true
            },
        );
        if let Some(error) = failure {
            return Err(error);
        }
        assert!(changed);
        assert!(matches!(result, Err(FootageQueryError::AnchorChanged)));
        assert!(query(&root, &request()?)?.rows.is_empty());
    }
    Ok(())
}

#[test]
fn last_admission_cannot_hide_changed_metadata_publication_or_tombstone() -> TestResult {
    for kind in ["metadata", "publication", "tombstone"] {
        let (root, _) = fixture(&format!("late-{kind}"))?;
        let request = request()?;
        let measured = query(&root, &request)?;
        let limits = FootageQueryLimits {
            max_metadata_bytes: measured.metadata_bytes_read as usize,
            max_metadata_objects: measured.metadata_objects_read as usize,
            ..FootageQueryLimits::default()
        };
        let row = &measured.rows[0];
        let identity = row.import_identity.to_text();
        let (_, identity) = identity.split_once(':').ok_or("import identity")?;
        let path = match kind {
            "metadata" => spool_path(&root, row.capsule_digest),
            "publication" => root
                .join("objects")
                .join(fss_publication::LOCAL_ROOTS_DIR)
                .join(format!(
                    "fi-{identity}{}",
                    fss_publication::ROOT_RECORD_SUFFIX
                )),
            _ => root
                .join("objects")
                .join(fss_publication::LOCAL_TOMBSTONES_DIR)
                .join(format!(
                    "{}{}",
                    row.capsule_digest.to_text().replacen(':', "-", 1),
                    fss_publication::TOMBSTONE_RECORD_SUFFIX,
                )),
        };
        let replacement = b"changed by final caller admission";
        let mut expected = bytes(&root)?;
        expected.insert(
            path.strip_prefix(&root)?.to_path_buf(),
            replacement.to_vec(),
        );
        let mut changed = false;
        let mut failure = None;
        let result = query_footage(&root, &request, &limits, &mut |stage| {
            if stage == "footage:complete" && !changed {
                failure = fs::write(&path, replacement).err();
                changed = true;
            }
            true
        });
        if let Some(error) = failure {
            return Err(error.into());
        }
        assert!(changed, "{kind} mutation was exercised");
        if kind == "tombstone" {
            assert!(result.is_err(), "late tombstone must refuse the page");
        } else {
            assert!(
                matches!(result, Err(FootageQueryError::InvalidRecord)),
                "{kind} changed after the earlier verification: {result:?}"
            );
        }
        assert_eq!(bytes(&root)?, expected, "query must not repair {kind}");
    }
    Ok(())
}

#[test]
fn incomplete_or_foreign_journal_suffixes_never_release_a_footage_page() -> TestResult {
    use crate::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};

    for (journal_index, relative) in [RELATIVE_PATH_LEDGER, RELATIVE_PATH_EFFECTS]
        .into_iter()
        .enumerate()
    {
        for (tail_index, tail) in [b"FSSJRN01".as_slice(), b"foreign journal suffix".as_slice()]
            .into_iter()
            .enumerate()
        {
            for late in [false, true] {
                let (root, _) = fixture(&format!("tail-{journal_index}-{tail_index}-{late}"))?;
                let path = root.join(relative);
                let mut pending = fs::read(&path)?;
                pending.extend_from_slice(tail);
                let mut expected = bytes(&root)?;
                expected.insert(path.strip_prefix(&root)?.to_path_buf(), pending.clone());
                if !late {
                    fs::write(&path, &pending)?;
                }
                let mut changed = !late;
                let mut failure = None;
                let result = query_footage(
                    &root,
                    &request()?,
                    &FootageQueryLimits::default(),
                    &mut |stage| {
                        if late && stage == "footage:complete" && !changed {
                            failure = fs::write(&path, &pending).err();
                            changed = true;
                        }
                        true
                    },
                );
                if let Some(error) = failure {
                    return Err(error.into());
                }
                assert!(changed, "journal suffix was exercised");
                assert!(
                    result.is_err(),
                    "{relative} suffix must refuse; late={late}"
                );
                assert_eq!(
                    bytes(&root)?,
                    expected,
                    "read must preserve the pending suffix"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn final_admission_cancellation_discards_the_page_without_mutation() -> TestResult {
    let (root, _) = fixture("final-cancel")?;
    let before = bytes(&root)?;
    for cancelled_at in ["footage:tombstone_final", "footage:complete"] {
        assert!(matches!(
            query_footage(
                &root,
                &request()?,
                &FootageQueryLimits::default(),
                &mut |stage| stage != cancelled_at,
            ),
            Err(FootageQueryError::Cancelled)
        ));
        assert_eq!(bytes(&root)?, before);
    }
    Ok(())
}

fn seed_tutk_import(
    deployment: &mut ReferenceDeployment,
    context: &ReplayCx,
    sensor: &str,
    stream: &str,
    frames: u32,
) -> TestResult<crate::ingest::tutk::AcquisitionSeal> {
    use crate::ingest::tutk::{AudioPolicy, TutkIngest, TutkIngestConfig, TutkIngestLimits};
    use fss_tutk::session::{AssembledFrame, SessionConfig, SessionEvent};

    let mut ing = TutkIngest::new(TutkIngestConfig {
        session: SessionConfig {
            uid: "SIMCAMSIMCAMSIMCAM11".to_owned(),
            enr: "sim-enr-16byte!!".to_owned(),
            mac: "00AA11BB22CC".to_owned(),
            audio: false,
            psk_truncated: false,
            seed: 77,
            entropy: None,
            known_tuples: vec![("HL_CAM4".to_owned(), "4.52.17.26".to_owned())],
        },
        sensor_id: SensorId::parse(sensor)?,
        stream_id: StreamId::parse(stream)?,
        site_lineage: SITE.to_owned(),
        audio: AudioPolicy::Disabled,
        limits: TutkIngestLimits::default(),
        known_tuples: vec![("HL_CAM4".to_owned(), "4.52.17.26".to_owned())],
    })?;
    ing.handle_event(
        SessionEvent::KAuthComplete {
            camera_info: r#"{"connectionRes":"1"}"#.to_owned(),
        },
        1_000,
    );
    ing.handle_event(
        SessionEvent::StreamStarted {
            payload: b"k10011".to_vec(),
        },
        1_100,
    );
    for i in 0..frames {
        let mut au = vec![0x00, 0x00, 0x00, 0x01, if i == 0 { 0x65 } else { 0x41 }];
        au.extend((0..24 + i as usize).map(|b| (b * 5 + i as usize) as u8));
        ing.handle_event(
            SessionEvent::Frame(AssembledFrame {
                channel: 0x05,
                frame_no: i,
                au,
                info: None,
                first_recv_ns: 3_000_000_000 + u64::from(i) * 33_333_333,
                last_recv_ns: 3_000_001_000 + u64::from(i) * 33_333_333,
                packets: 1,
                gap_before: false,
            }),
            3_000_001_000 + u64::from(i) * 33_333_333,
        );
    }
    Ok(ing.seal_acquisition(deployment, "HL_CAM4/4.52.17.26", context)?)
}

#[test]
fn tutk_and_file_imports_coexist_in_unified_footage_index_with_zero_other_adapters() -> TestResult {
    let (root, file_receipt) = fixture("tutk-unified")?;
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    let tutk_seal = seed_tutk_import(
        &mut deployment,
        &context,
        "sensor:tutk-front-porch",
        "stream:tutk-main",
        4,
    )?;
    drop(deployment);

    let report = crate::doctor::inspect_deployment(&root);
    assert_eq!(report.verdict, crate::doctor::DoctorVerdict::Healthy);

    let mut req = request()?;
    req.max_entries = 32;
    let all = query(&root, &req)?;
    assert_eq!(all.other_adapter_imports, 0);
    assert_eq!(all.scanned_capsules, file_receipt.capsule_count + 4);
    assert_eq!(all.matched_capsules, file_receipt.capsule_count + 4);

    let file_rows: Vec<_> = all
        .rows
        .iter()
        .filter(|r| r.adapter_id == crate::ingest::ADP_FILE_ROW_ID)
        .collect();
    let tutk_rows: Vec<_> = all
        .rows
        .iter()
        .filter(|r| r.adapter_id == crate::ingest::tutk::ADAPTER)
        .collect();
    assert_eq!(file_rows.len(), file_receipt.capsule_count);
    assert_eq!(tutk_rows.len(), 4);
    assert!(file_rows.iter().all(|r| r.adapter_family() == "file"));
    assert!(tutk_rows.iter().all(|r| {
        r.adapter_family() == crate::ingest::tutk::ADAPTER_FAMILY
            && r.adapter_generation == "HL_CAM4/4.52.17.26"
            && r.import_identity == tutk_seal.import_identity
            && r.import_root == tutk_seal.import_root
            && r.manifest_digest == tutk_seal.manifest_digest
            && r.declared_origin_digest.is_none()
            && r.capsule.sensor_id.as_str() == "sensor:tutk-front-porch"
            && r.capsule.stream_id.as_str() == "stream:tutk-main"
    }));
    assert!(all.epistemic().propositions.iter().any(|p| {
        p.id == "claim:footage:record-selection"
            && p.statement
                .contains("Other-adapter completed imports outside this scope: 0.")
    }));

    // Filter down to only the TUTK sensor.
    req.filter.sensor = Some(SensorId::parse("sensor:tutk-front-porch")?);
    let filtered = query(&root, &req)?;
    assert_eq!(filtered.matched_capsules, 4);
    assert!(
        filtered
            .rows
            .iter()
            .all(|r| r.adapter_id == crate::ingest::tutk::ADAPTER)
    );

    // Deletion cleanly removes the TUTK import from footage queries.
    let context = cx(&root)?;
    let mut deployment = ReferenceDeployment::open(&root, SITE, &context)?;
    let plan = plan_deletion(&deployment, tutk_seal.import_identity, &context)?;
    assert!(plan.blockers.is_empty());
    let digest = plan.digest()?;
    let approval = approval_digest(digest, SITE, "operator:footage-query")?;
    commit_deletion(
        &mut deployment,
        digest,
        approval,
        "operator:footage-query",
        &context,
    )?;
    drop(deployment);
    let after_delete = query(&root, &req)?;
    assert_eq!(after_delete.matched_capsules, 0);
    assert_eq!(after_delete.other_adapter_imports, 0);
    Ok(())
}

#[test]
fn corrupt_or_missing_metadata_under_tight_budget_reports_invalid_record_not_over_budget()
-> TestResult {
    let (root, _) = fixture("tight-corrupt-kind")?;
    let req = request()?;
    let measured = query(&root, &req)?;
    let row = measured.rows[0].clone();

    // Pick a byte budget that is ample for the query (< default 16 MiB max_object_bytes) so
    // `allowance(max_object_bytes) < max_object_bytes` on every metadata object read.
    let tight_sufficient = FootageQueryLimits {
        max_metadata_bytes: (measured.metadata_bytes_read as usize)
            .saturating_add(4096)
            .min(OrientLimits::default().max_object_bytes - 1),
        ..FootageQueryLimits::default()
    };
    assert!(query_footage(&root, &req, &tight_sufficient, &mut |_| true).is_ok());

    // Tamper the capsule spool object: must be reported as InvalidRecord, NOT OverBudget.
    let capsule_path = spool_path(&root, row.capsule_digest);
    fs::write(&capsule_path, b"corrupted spool metadata bytes")?;
    assert!(matches!(
        query_footage(&root, &req, &tight_sufficient, &mut |_| true),
        Err(FootageQueryError::InvalidRecord)
    ));

    // Delete the capsule spool object altogether: also InvalidRecord, NOT OverBudget.
    fs::remove_file(&capsule_path)?;
    assert!(matches!(
        query_footage(&root, &req, &tight_sufficient, &mut |_| true),
        Err(FootageQueryError::InvalidRecord)
    ));
    Ok(())
}
