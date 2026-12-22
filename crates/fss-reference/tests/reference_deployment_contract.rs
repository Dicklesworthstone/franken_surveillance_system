#![forbid(unsafe_code)]
//! Deterministic contract tests for [`ReferenceDeployment`].

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

use fss_core::{
    BatchId, CapsuleId, CaptureInterval, ContentDigest, ContractBasis, ContractBasisRegistryBytes,
    EffectState, EventId, EvidenceDelta, EvidenceDeltaBatch, HandoffId, IdempotencyKey, MissionId,
    ObjectId, ObligationId, OperationId, Plane, PrincipalId, ProbabilityInterval, SensorId,
    SessionId, TimestampNs,
};
use fss_ledger::{
    AppendPhase, DurableLedgerError, DurableReferenceLedger, IncompleteTailPolicy, JournalError,
    doctor_path, inspect as inspect_journal, quarantine_path_for,
};
use fss_object::{InMemoryObjectStore, ObjectLimits, ObjectManifest};
use fss_publication::{
    LOCAL_ROOTS_DIR, LedgerCutPoint, LocalPublicationError, LocalPublicationState,
    LocalRootPublisher, PublishCutPoint, ROOT_RECORD_SUFFIX, ROOT_TEMP_SUFFIX, RootLedgerOutcome,
    SlotName,
};
use fss_reference::reference_deployment::KNOWN_LEDGER_DELTA_FAMILIES;
use fss_reference::{
    DEPLOYMENT_CANCEL_STAGES, DEPLOYMENT_LAYOUT_FILENAME, DeliveryPlan, DeploymentLayout,
    DeploymentLimits, DurableEffectError, MockModelScript, MockModelSpec, MockSemanticLabel,
    PrepareAlertParams, RecoveryAction, RecoveryReceipt, ReferenceDeployment, ReferenceError,
    ReferenceEventReceipt, ReferenceModelObservation, ReferencePolicyAction,
    ReferencePolicyDecision, ReferenceProviderBehavior, ReferenceSituationRequest, ReplayCx,
    VirtualCameraSpec, execute_mock_model, run_reference_capture,
};

#[path = "caplog_support/mod.rs"]
mod caplog_support;
use caplog_support::Record;

fn temp_deployment_dir(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let nanos = 1_700_000_000_u64;
    let dir = std::env::temp_dir().join(format!(
        "fss-ref-deploy-{tag}-{nanos}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn sample_interval(start: u64, end: u64) -> Result<CaptureInterval, Box<dyn Error>> {
    let earliest = TimestampNs(start as i128);
    let latest = TimestampNs(end as i128);
    Ok(CaptureInterval::new(earliest, latest)?)
}

fn test_cx(label: &str) -> Result<ReplayCx, Box<dyn Error>> {
    let spec = fss_core::RootAuthoritySpec {
        trace_id: format!("trace:test-{label}"),
        operation_id: OperationId::parse(format!("operation:test-{label}"))?,
        principal: format!("operator:test-{label}"),
        capabilities: vec![fss_reference::ADP_REPLAY_ROW_ID.to_string()],
        deadline: None,
        priority: 10,
        budgets: fss_core::BudgetVector::default(),
        privacy_scope: "privacy:internal".to_string(),
        retention_scope: "retention:ephemeral".to_string(),
        anchor_universe: ContentDigest::sha256(b"test-anchor-universe"),
        generation: 1,
    };
    let root_auth = fss_core::ContextAuthority::new_root(spec)?;
    let scratch_root = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("test-replay-cx-{label}-{}", std::process::id()));
    let io = fss_reference::ReplayIoAuthority::from_context_authority(&root_auth, scratch_root)?;
    Ok(ReplayCx::new(io))
}

#[test]
fn open_reopen_clean_cycle() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("open-reopen")?;
    let cx = test_cx("open-reopen")?;

    // 1. Open empty root creates all required directories and LAYOUT.
    let mut dep = ReferenceDeployment::open(&dir, "site:deploy:test", &cx)?;
    assert_eq!(dep.root(), dir.as_path());
    assert_eq!(dep.site_lineage(), "site:deploy:test");

    let layout_file = dir.join(DEPLOYMENT_LAYOUT_FILENAME);
    assert!(layout_file.exists());
    let expected_layout = DeploymentLayout::new(
        "site:deploy:test",
        DeploymentLimits::standard().canonical_digest()?,
    );
    assert_eq!(dep.layout_report(), &expected_layout);

    // Stage and publish an object.
    let slot = SlotName::parse("slot-sample")?;
    let staged = dep.stage_and_publish(&slot, &[b"sample-payload-1"], &cx)?;
    assert_eq!(staged.slot, slot);
    let manifest = ObjectManifest::new("slot-sample", staged.manifest.children().to_vec(), None)?;
    let receipt = dep.publish_and_commit(&slot, &manifest, sample_interval(1, 2)?, &cx)?;
    assert_eq!(receipt.slot, slot);
    assert!(dep.reconcile()?.is_clean());

    let anchor_before = dep.current_anchor().clone();
    drop(dep);

    // 2. Reopen existing root recovers layout, anchor, and clean unreferenced/reconcile state.
    let mut dep2 = ReferenceDeployment::reopen(&dir, "site:deploy:test", &cx)?;
    let unreferenced_count = dep2.recovery_report().unreferenced_objects.len();
    let reconcile_clean = dep2.reconcile()?.is_clean();
    assert_eq!(dep2.current_anchor(), &anchor_before);
    assert_eq!(dep2.layout_report(), &expected_layout);
    assert_eq!(unreferenced_count, 0);
    assert!(reconcile_clean);

    let expected_root = format!("{}", receipt.root);
    let observed_root = dep2
        .publisher()
        .root(&slot)
        .map(|r| format!("{}", r.root))
        .unwrap_or_default();
    let rec = Record::new("open_reopen_clean_cycle")
        .check(
            "anchor_matches",
            true,
            dep2.current_anchor() == &anchor_before,
        )
        .check(
            "commit_sequence",
            anchor_before.commit_sequence,
            dep2.current_anchor().commit_sequence,
        )
        .check(
            "layout_matches",
            true,
            dep2.layout_report() == &expected_layout,
        )
        .check("unreferenced_objects", 0_usize, unreferenced_count)
        .check("reconcile_clean", true, reconcile_clean)
        .check(
            "published_root",
            expected_root.as_str(),
            observed_root.as_str(),
        );
    rec.emit_checked(started.elapsed().as_millis(), true);

    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn repeated_payload_roles_retry_after_reopen() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("equal-payload-roles")?;
    let cx = test_cx("equal-payload-roles")?;
    let slot = SlotName::parse("slot-equal-payload-roles")?;
    let first = b"one source used by multiple semantic roles".as_slice();
    let second = b"one decode receipt used by multiple semantic roles".as_slice();
    let expected = ObjectManifest::new(
        slot.as_str(),
        [ContentDigest::sha256(first), ContentDigest::sha256(second)],
        None,
    )?;
    let mut dep = ReferenceDeployment::open(&dir, "site:equal-payload-roles", &cx)?;
    let initial_anchor = dep.current_anchor().clone();
    let staged = dep.stage_and_publish(&slot, &[second, first, second, first], &cx)?;
    assert_eq!(staged.manifest, expected);
    assert_eq!(staged.root, expected.root());
    // root() also exposes staged metadata; visibility requires the explicit state/list.
    assert_eq!(
        dep.publisher().root(&slot).map(|root| root.state),
        Some(LocalPublicationState::Staged)
    );
    assert_eq!(dep.publisher().visible_roots().count(), 0);
    let root_record = dep
        .publisher()
        .root_dir()
        .join(fss_publication::LOCAL_ROOTS_DIR)
        .join(format!("{slot}{}", fss_publication::ROOT_RECORD_SUFFIX));
    assert!(!root_record.exists());
    assert!(dep.ledger().batches().is_empty());
    assert_eq!(dep.current_anchor(), &initial_anchor);
    assert_eq!(dep.publisher().spool().object_count(), 3);

    let committed = dep.publish_and_commit(&slot, &staged.manifest, sample_interval(1, 2)?, &cx)?;
    assert_eq!(committed.outcome, RootLedgerOutcome::Committed);
    assert_eq!(committed.closure_object_count, 3);
    assert!(root_record.is_file());
    let anchor = dep.current_anchor().clone();
    drop(dep);

    let mut dep = ReferenceDeployment::reopen(&dir, "site:equal-payload-roles", &cx)?;
    for payload in [first, second] {
        assert_eq!(
            dep.publisher()
                .spool()
                .read(ContentDigest::sha256(payload))?,
            payload
        );
    }
    // Exact publication is the retry boundary: staging deliberately refuses visible slots.
    // The independently constructed unique-child manifest names the same stored object graph.
    let retry = dep.publish_and_commit(&slot, &expected, sample_interval(1, 2)?, &cx)?;
    assert_eq!(retry.outcome, RootLedgerOutcome::AlreadyLedgered);
    assert_eq!(retry.root, committed.root);
    assert_eq!(retry.batch_id, committed.batch_id);
    assert_eq!(retry.anchor, committed.anchor);
    assert_eq!(retry.closure_object_count, 3);
    assert_eq!(
        dep.publisher()
            .root_closure(&slot)
            .map(|objects| objects.len()),
        Some(3)
    );
    assert_eq!(dep.current_anchor(), &anchor);
    assert_eq!(dep.ledger().batches().len(), 1);
    assert_eq!(dep.publisher().spool().object_count(), 3);
    Record::new("repeated_payload_roles_retry_after_reopen")
        .check(
            "retry_already_ledgered",
            true,
            retry.outcome == RootLedgerOutcome::AlreadyLedgered,
        )
        .check("closure_objects", 3_usize, retry.closure_object_count)
        .check("batches", 1_usize, dep.ledger().batches().len())
        .emit_checked(started.elapsed().as_millis(), true);
    drop(dep);
    fs::remove_dir_all(dir)?;
    Ok(())
}

#[test]
fn repeated_payload_roles_input_limit() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("equal-payload-input-limit")?;
    let cx = test_cx("equal-payload-input-limit")?;
    let slot = SlotName::parse("slot-equal-payload-input-limit")?;
    let limits = DeploymentLimits {
        manifest_children_max: 2,
        ..DeploymentLimits::standard()
    };
    let mut dep =
        ReferenceDeployment::open_with_limits(&dir, "site:equal-payload-input-limit", limits, &cx)?;
    let anchor = dep.current_anchor().clone();
    let payload = b"identical payload".as_slice();
    let (observed_limit, observed_max, observed_actual) =
        match dep.stage_and_publish(&slot, &[payload, payload, payload], &cx) {
            Err(ReferenceError::CapacityExceeded {
                limit,
                maximum,
                actual,
            }) => (limit, maximum, actual),
            other => return Err(format!("expected CapacityExceeded, got {other:?}").into()),
        };
    assert_eq!(observed_limit, "manifest_children_max");
    assert_eq!(observed_max, 2);
    assert_eq!(observed_actual, 3);
    assert_eq!(dep.publisher().spool().object_count(), 0);
    assert!(dep.publisher().root(&slot).is_none());
    assert_eq!(dep.current_anchor(), &anchor);
    assert!(dep.ledger().batches().is_empty());
    Record::new("repeated_payload_roles_input_limit")
        .check("limit", "manifest_children_max", observed_limit)
        .check("maximum", 2_u64, observed_max)
        .check("actual", 3_u64, observed_actual)
        .check(
            "spool_objects",
            0_usize,
            dep.publisher().spool().object_count(),
        )
        .emit_checked(started.elapsed().as_millis(), true);
    drop(dep);
    fs::remove_dir_all(dir)?;
    Ok(())
}

fn dir_entry_names(dir: &std::path::Path) -> Result<Vec<String>, Box<dyn Error>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        names.push(entry?.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

#[test]
fn not_a_deployment_non_empty_without_layout() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("not-a-deployment")?;
    let cx = test_cx("not-a-deployment")?;

    // Populate directory with foreign file and no LAYOUT.
    fs::write(dir.join("foreign.txt"), b"foreign data")?;

    let err = match ReferenceDeployment::open(&dir, "site:nonempty", &cx) {
        Err(e) => e,
        Ok(_) => return Err("expected open on non-empty root without LAYOUT to fail".into()),
    };
    assert!(err.is_not_a_deployment());
    assert_eq!(fs::read(dir.join("foreign.txt"))?, b"foreign data");
    assert_eq!(dir_entry_names(&dir)?, vec!["foreign.txt"]);

    // open_for_recovery must also refuse without creating LAYOUT or objects.
    let rec_err = match ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::TruncateIncompleteLedgerTail,
        &cx,
    ) {
        Err(e) => e,
        Ok(_) => return Err("expected recovery on non-deployment to fail".into()),
    };
    assert!(rec_err.is_not_a_deployment());
    assert!(!dir.join(DEPLOYMENT_LAYOUT_FILENAME).exists());
    assert!(!dir.join("objects").exists());
    assert_eq!(dir_entry_names(&dir)?, vec!["foreign.txt"]);
    Record::new("not_a_deployment_non_empty_without_layout")
        .check("open_not_a_deployment", true, err.is_not_a_deployment())
        .check(
            "recovery_not_a_deployment",
            true,
            rec_err.is_not_a_deployment(),
        )
        .check(
            "layout_absent",
            true,
            !dir.join(DEPLOYMENT_LAYOUT_FILENAME).exists(),
        )
        .emit_checked(started.elapsed().as_millis(), true);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn sample_situation_request<'a>(
    decision: &'a ReferencePolicyDecision,
    receipt: &'a ReferenceEventReceipt,
) -> Result<ReferenceSituationRequest<'a>, Box<dyn Error>> {
    Ok(ReferenceSituationRequest {
        mission_id: MissionId::parse("mission:refdep:contract")?,
        session_id: SessionId::parse("session:refdep:contract")?,
        principal_id: PrincipalId::parse("principal:refdep:contract")?,
        objective_id: "objective:protect-reference-boundary".to_owned(),
        revision: 1,
        contract_basis: ContractBasis::from_registry_bytes(
            ContractBasisRegistryBytes::new(
                b"schemas",
                b"operations",
                b"views",
                b"capabilities",
                b"errors",
                b"costs",
                "fss-reference:contract",
            )
            .with_accepted_nightly("nightly-2026-08-31"),
        ),
        previous_anchor: None,
        predecessor_publication: None,
        decision,
        event_receipt: receipt,
        alert_plan: None,
        alert_outcome: None,
        coverage_witness: None,
        coverage_record: None,
        available_capabilities: [
            "capability:alert.prepare".to_owned(),
            "capability:alert.commit".to_owned(),
            fss_reference::CAPABILITY_EFFECT_RECONCILE.to_owned(),
        ]
        .into_iter()
        .collect(),
        created_at: TimestampNs(1_000),
    })
}

#[test]
fn path_independence_anchor_publication_handoff() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir_a = temp_deployment_dir("path-indep-a")?;
    let dir_b = temp_deployment_dir("path-indep-b")?;
    let cx = test_cx("path-indep")?;

    let mut dep_a = ReferenceDeployment::open(&dir_a, "site:path:indep", &cx)?;
    let mut dep_b = ReferenceDeployment::open(&dir_b, "site:path:indep", &cx)?;

    // Layout digests must be identical regardless of root path.
    let layout_a = dep_a.layout_report().canonical_digest()?;
    let layout_b = dep_b.layout_report().canonical_digest()?;
    assert_eq!(layout_a, layout_b);

    // Identical staging and publication produce identical receipts.
    let slot = SlotName::parse("slot-deterministic")?;
    let payload = b"deterministic-content-bytes-001";
    let digest_a = dep_a.stage_payload(payload)?;
    let digest_b = dep_b.stage_payload(payload)?;
    assert_eq!(digest_a, digest_b);

    // Identical publish_and_commit produces identical root ledger receipts.
    let manifest_a = ObjectManifest::new("slot-deterministic", [digest_a], None)?;
    let manifest_b = ObjectManifest::new("slot-deterministic", [digest_b], None)?;
    let validity = sample_interval(100, 200)?;

    let commit_a = dep_a.publish_and_commit(&slot, &manifest_a, validity, &cx)?;
    let commit_b = dep_b.publish_and_commit(&slot, &manifest_b, validity, &cx)?;
    assert_eq!(commit_a.root, commit_b.root);
    assert_eq!(commit_a.anchor, commit_b.anchor);
    assert_eq!(dep_a.current_anchor(), dep_b.current_anchor());

    // Identical event publication, situation compilation, and handoff sealing produce identical
    // digests across both roots (excluding plan digests, which bind path/dev/inode).
    let decision_a = corroborated_decision(&mut dep_a, "path-indep-a", &cx)?;
    let decision_b = corroborated_decision(&mut dep_b, "path-indep-b", &cx)?;
    let event_a = dep_a.publish_event(&decision_a, &cx)?;
    let event_b = dep_b.publish_event(&decision_b, &cx)?;
    assert_eq!(event_a.event_root, event_b.event_root);
    assert_eq!(event_a.authority_anchor, event_b.authority_anchor);

    let sit_a = dep_a.compile_situation(sample_situation_request(&decision_a, &event_a)?, &cx)?;
    let sit_b = dep_b.compile_situation(sample_situation_request(&decision_b, &event_b)?, &cx)?;
    let handoff_a = dep_a.seal_handoff(
        &sit_a,
        HandoffId::parse("handoff:path-indep:1")?,
        TimestampNs(1_000),
        TimestampNs(2_000),
        &cx,
    )?;
    let handoff_b = dep_b.seal_handoff(
        &sit_b,
        HandoffId::parse("handoff:path-indep:1")?,
        TimestampNs(1_000),
        TimestampNs(2_000),
        &cx,
    )?;
    assert_eq!(handoff_a.anchor, handoff_b.anchor);
    assert_eq!(handoff_a.handoff_root, handoff_b.handoff_root);
    assert_eq!(
        handoff_a.situation_capsule_root,
        handoff_b.situation_capsule_root
    );

    let root_a_str = format!("{}", commit_a.root);
    let root_b_str = format!("{}", commit_b.root);
    let handoff_a_str = format!("{}", handoff_a.handoff_root);
    let handoff_b_str = format!("{}", handoff_b.handoff_root);
    Record::new("path_independence_anchor_publication_handoff")
        .check("layout_equal", true, layout_a == layout_b)
        .check("publication_root", root_a_str.as_str(), root_b_str.as_str())
        .check(
            "anchor_equal",
            true,
            dep_a.current_anchor() == dep_b.current_anchor(),
        )
        .check(
            "handoff_root",
            handoff_a_str.as_str(),
            handoff_b_str.as_str(),
        )
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep_a);
    drop(dep_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
    Ok(())
}

#[test]
fn second_concurrent_open_deployment_locked() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("locked")?;
    let cx = test_cx("locked")?;

    let dep1 = ReferenceDeployment::open(&dir, "site:lock:test", &cx)?;

    // Second open on the same root returns typed DeploymentLocked error.
    let err = match ReferenceDeployment::open(&dir, "site:lock:test", &cx) {
        Err(e) => e,
        Ok(_) => return Err("expected second open to fail with deployment locked".into()),
    };

    let is_locked = err.is_deployment_locked();
    assert!(is_locked);
    match err {
        ReferenceError::DeploymentLocked { path } => {
            assert_eq!(path, dir.join("objects").join("LOCK"));
        }
        other => return Err(format!("expected DeploymentLocked, got {other:?}").into()),
    }

    // Drop first deployment; second open now succeeds.
    drop(dep1);
    let dep2 = ReferenceDeployment::open(&dir, "site:lock:test", &cx)?;
    assert_eq!(dep2.site_lineage(), "site:lock:test");
    Record::new("second_concurrent_open_deployment_locked")
        .check("locked_error", true, is_locked)
        .check("reopen_after_drop", "site:lock:test", dep2.site_lineage())
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn refused_second_open_journals_byte_identical() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("journals-untouched")?;
    let cx = test_cx("journals-untouched")?;

    let mut dep1 = ReferenceDeployment::open(&dir, "site:untouched", &cx)?;
    let slot = SlotName::parse("slot-untouched")?;
    let payload_digest = dep1.stage_payload(b"untouched-payload")?;
    let manifest = ObjectManifest::new("slot-untouched", [payload_digest], None)?;
    let _commit = dep1.publish_and_commit(&slot, &manifest, sample_interval(10, 20)?, &cx)?;

    let ledger_path = dir.join("ledger/journal.fssj");
    let effects_path = dir.join("effects/journal.fssj");

    let ledger_bytes_before = fs::read(&ledger_path)?;
    let effects_bytes_before = fs::read(&effects_path)?;

    // Attempt second open while dep1 is active.
    let err = match ReferenceDeployment::open(&dir, "site:untouched", &cx) {
        Err(e) => e,
        Ok(_) => return Err("expected second open to fail".into()),
    };
    assert!(err.is_deployment_locked());

    // Both journals must remain strictly byte-identical.
    let ledger_bytes_after = fs::read(&ledger_path)?;
    let effects_bytes_after = fs::read(&effects_path)?;
    assert_eq!(ledger_bytes_before, ledger_bytes_after);
    assert_eq!(effects_bytes_before, effects_bytes_after);
    Record::new("refused_second_open_journals_byte_identical")
        .check("locked", true, err.is_deployment_locked())
        .check(
            "ledger_unchanged",
            true,
            ledger_bytes_before == ledger_bytes_after,
        )
        .check(
            "effects_unchanged",
            true,
            effects_bytes_before == effects_bytes_after,
        )
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep1);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ledger_incomplete_tail_truncate_recovery() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("incomplete-tail")?;
    let cx = test_cx("incomplete-tail")?;

    let mut dep = ReferenceDeployment::open(&dir, "site:tail:test", &cx)?;
    let slot = SlotName::parse("slot-tail")?;
    let payload_digest = dep.stage_payload(b"tail-object")?;
    let manifest = ObjectManifest::new("slot-tail", [payload_digest], None)?;
    let _commit = dep.publish_and_commit(&slot, &manifest, sample_interval(10, 20)?, &cx)?;
    drop(dep);

    // Corrupt ledger journal by appending a torn record header (matching magic prefix).
    let ledger_path = dir.join("ledger/journal.fssj");
    let len_before = fs::metadata(&ledger_path)?.len();
    {
        let mut file = OpenOptions::new().append(true).open(&ledger_path)?;
        file.write_all(b"FSSJRN01\x00\x01torn-header-bytes")?;
        file.flush()?;
    }

    // Reopen must reject incomplete tail with next_affordance naming recover.
    let expected_affordance = format!(
        "fss-lab recover --root {} --truncate-incomplete-tail ledger",
        dir.display()
    );
    let err = match ReferenceDeployment::open(&dir, "site:tail:test", &cx) {
        Err(e) => e,
        Ok(_) => return Err("expected open to reject incomplete tail".into()),
    };

    match err {
        ReferenceError::IncompleteJournalTail {
            path,
            next_affordance,
            ..
        } => {
            assert_eq!(path, ledger_path);
            assert_eq!(next_affordance, expected_affordance);
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }

    // Execute open_for_recovery to truncate incomplete tail.
    let recovery_receipt = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::TruncateIncompleteLedgerTail,
        &cx,
    )?;

    match recovery_receipt {
        RecoveryReceipt::TruncatedLedgerTail {
            path,
            committed_len,
            truncated_bytes,
            last_root_before,
            last_root_after,
        } => {
            assert_eq!(path, ledger_path);
            assert_eq!(committed_len, len_before);
            assert_eq!(truncated_bytes, 8 + 2 + 17); // magic (8) + version (2) + torn text (17)
            assert_eq!(last_root_before, last_root_after);
        }
        other => return Err(format!("unexpected recovery receipt: {other:?}").into()),
    }

    // Reopen now succeeds cleanly.
    let dep2 = ReferenceDeployment::open(&dir, "site:tail:test", &cx)?;
    assert_eq!(dep2.site_lineage(), "site:tail:test");
    Record::new("ledger_incomplete_tail_truncate_recovery")
        .check(
            "committed_len",
            len_before,
            fs::metadata(&ledger_path)?.len(),
        )
        .check("reopen_ok", "site:tail:test", dep2.site_lineage())
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn recovery_refuses_corrupt_history() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("corrupt-history")?;
    let cx = test_cx("corrupt-history")?;

    let mut dep = ReferenceDeployment::open(&dir, "site:history:test", &cx)?;
    let slot = SlotName::parse("slot-history")?;
    let payload_digest = dep.stage_payload(b"history-payload-1")?;
    let manifest = ObjectManifest::new("slot-history", [payload_digest], None)?;
    let _commit = dep.publish_and_commit(&slot, &manifest, sample_interval(1, 2)?, &cx)?;
    drop(dep);

    let ledger_path = dir.join("ledger/journal.fssj");

    // Synthesize a structurally valid record with non-sequential sequence (seq 999 instead of 2).
    let record_magic = b"FSSJRN01";
    let version: u16 = 1;
    let sequence: u64 = 999;
    let kind: u16 = 1;
    let payload = b"structurally-valid-payload";
    let payload_len: u32 = payload.len() as u32;
    let previous_root = [0_u8; 32];
    let payload_digest = fss_core::sha256(payload);

    // Compute expected root for valid framing:
    let mut root_buf = Vec::new();
    root_buf.extend_from_slice(b"FSS-JOURNAL-RECORD-ROOT-V1\0");
    root_buf.extend_from_slice(&sequence.to_be_bytes());
    root_buf.extend_from_slice(&kind.to_be_bytes());
    root_buf.extend_from_slice(&payload_len.to_be_bytes());
    root_buf.extend_from_slice(&previous_root);
    root_buf.extend_from_slice(&payload_digest);
    let committed_root = fss_core::sha256(&root_buf);

    let mut valid_record_bytes = Vec::new();
    valid_record_bytes.extend_from_slice(record_magic);
    valid_record_bytes.extend_from_slice(&version.to_be_bytes());
    valid_record_bytes.extend_from_slice(&sequence.to_be_bytes());
    valid_record_bytes.extend_from_slice(&kind.to_be_bytes());
    valid_record_bytes.extend_from_slice(&payload_len.to_be_bytes());
    valid_record_bytes.extend_from_slice(&previous_root);
    valid_record_bytes.extend_from_slice(&payload_digest);
    valid_record_bytes.extend_from_slice(payload);
    valid_record_bytes.extend_from_slice(b"FSSCMT01");
    valid_record_bytes.extend_from_slice(&committed_root);

    // Append this valid record to the ledger.
    {
        let mut file = OpenOptions::new().append(true).open(&ledger_path)?;
        file.write_all(&valid_record_bytes)?;
        file.flush()?;
    }

    // doctor reports foreign range starting at this record.
    let journal_before_refusal = fs::read(&ledger_path)?;
    let report = doctor_path(&ledger_path)?;
    assert!(report.has_foreign_bytes());
    let plan = report.plan(&ledger_path)?;

    // Attempting to apply repair must be refused with RecoverCorruptHistory and leave journal untouched.
    let err = match ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedLedgerRepair {
            plan_digest: plan.plan_digest(),
        },
        &cx,
    ) {
        Err(e) => e,
        Ok(_) => return Err("expected recovery to refuse corrupt history".into()),
    };

    let is_corrupt_history = err.is_recover_corrupt_history();
    assert!(is_corrupt_history);
    match err {
        ReferenceError::RecoverCorruptHistory { path, offset } => {
            assert_eq!(path, ledger_path);
            assert_eq!(offset, report.committed_len());
        }
        other => return Err(format!("unexpected error variant: {other:?}").into()),
    }
    let journal_after_refusal = fs::read(&ledger_path)?;
    assert_eq!(journal_before_refusal, journal_after_refusal);
    Record::new("recovery_refuses_corrupt_history")
        .check("refused_corrupt_history", true, is_corrupt_history)
        .check(
            "journal_unchanged",
            true,
            journal_before_refusal == journal_after_refusal,
        )
        .emit_checked(started.elapsed().as_millis(), true);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ledger_sealed_repair_quarantine_sidecar() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("quarantine-garbage")?;
    let cx = test_cx("quarantine-garbage")?;

    let mut dep = ReferenceDeployment::open(&dir, "site:garbage:test", &cx)?;
    let slot = SlotName::parse("slot-garbage")?;
    let payload_digest = dep.stage_payload(b"pre-garbage-payload")?;
    let manifest = ObjectManifest::new("slot-garbage", [payload_digest], None)?;
    let _commit = dep.publish_and_commit(&slot, &manifest, sample_interval(1, 5)?, &cx)?;
    drop(dep);

    let ledger_path = dir.join("ledger/journal.fssj");
    let committed_len_before = fs::metadata(&ledger_path)?.len();
    let foreign_bytes = b"random-non-record-foreign-trailing-bytes-1234567890";

    // Append arbitrary trailing garbage (no RECORD_MAGIC).
    {
        let mut file = OpenOptions::new().append(true).open(&ledger_path)?;
        file.write_all(foreign_bytes)?;
        file.flush()?;
    }

    let report = doctor_path(&ledger_path)?;
    assert!(report.has_foreign_bytes());
    let plan = report.plan(&ledger_path)?;

    // Mismatched plan digest is refused without mutating the journal.
    let bytes_before_mismatch = fs::read(&ledger_path)?;
    let wrong_digest = ContentDigest::sha256(b"wrong-ledger-plan-digest");
    let mismatch = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedLedgerRepair {
            plan_digest: wrong_digest,
        },
        &cx,
    );
    let mismatch_refused = matches!(
        mismatch,
        Err(ReferenceError::PlanDigestMismatch { expected, actual })
            if expected == wrong_digest && actual == plan.plan_digest()
    );
    assert!(mismatch_refused);
    assert_eq!(fs::read(&ledger_path)?, bytes_before_mismatch);

    let recovery_receipt = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedLedgerRepair {
            plan_digest: plan.plan_digest(),
        },
        &cx,
    )?;

    match recovery_receipt {
        RecoveryReceipt::AppliedLedgerRepair(receipt) => {
            assert_eq!(receipt.committed_len(), committed_len_before);
            assert_eq!(receipt.quarantined_length(), foreign_bytes.len() as u64);
        }
        other => return Err(format!("unexpected recovery receipt: {other:?}").into()),
    }

    let foreign_digest = ContentDigest::sha256(foreign_bytes);
    let sidecar = quarantine_path_for(&ledger_path, foreign_digest);
    assert!(sidecar.is_file(), "quarantine sidecar must exist");
    assert_eq!(fs::read(&sidecar)?, foreign_bytes);

    // After repair, journal reopens cleanly.
    let dep2 = ReferenceDeployment::open(&dir, "site:garbage:test", &cx)?;
    assert_eq!(dep2.site_lineage(), "site:garbage:test");
    Record::new("ledger_sealed_repair_quarantine_sidecar")
        .check("mismatch_refused", true, mismatch_refused)
        .check("sidecar_exists", true, sidecar.is_file())
        .check(
            "quarantined_len",
            foreign_bytes.len() as u64,
            fs::metadata(&sidecar)?.len(),
        )
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn append_batch_idempotency_and_conflict() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("batch-idempotency")?;
    let cx = test_cx("batch-idempotency")?;

    let mut dep = ReferenceDeployment::open(&dir, "site:batch:idemp", &cx)?;
    let payload_digest_1 = dep.stage_payload(b"batch-payload-1")?;
    let payload_digest_2 = dep.stage_payload(b"batch-payload-2")?;

    let delta_1 = EvidenceDelta {
        delta_id: "delta:batch:001".to_owned(),
        family: "sensor_capsule".to_owned(),
        object_id: ObjectId::parse("object:sensor:1")?,
        prior_generation: None,
        new_generation: 1,
        validity: sample_interval(100, 200)?,
        plane: Plane::Authority,
        payload_digest: payload_digest_1,
        witness_digest: None,
        operation_id: None,
    };

    let batch_id_1 = BatchId::parse("batch:authority:001")?;
    let anchor_1 = dep.append_batch(
        batch_id_1.clone(),
        vec![delta_1.clone()],
        vec![payload_digest_1],
        &cx,
    )?;
    assert_eq!(anchor_1.commit_sequence, 1);

    // 1. Immediate identical retry returns committed anchor.
    let retry_anchor = dep.append_batch(
        batch_id_1.clone(),
        vec![delta_1.clone()],
        vec![payload_digest_1],
        &cx,
    )?;
    assert_eq!(retry_anchor, anchor_1);

    // 2. Commit an unrelated batch.
    let delta_2 = EvidenceDelta {
        delta_id: "delta:batch:002".to_owned(),
        family: "sensor_capsule".to_owned(),
        object_id: ObjectId::parse("object:sensor:2")?,
        prior_generation: None,
        new_generation: 1,
        validity: sample_interval(200, 300)?,
        plane: Plane::Authority,
        payload_digest: payload_digest_2,
        witness_digest: None,
        operation_id: None,
    };
    let batch_id_2 = BatchId::parse("batch:authority:002")?;
    let anchor_2 = dep.append_batch(batch_id_2, vec![delta_2], vec![payload_digest_2], &cx)?;
    assert_eq!(anchor_2.commit_sequence, 2);

    // 3. Retry batch 1 after unrelated batch commit returns original anchor_1, NOT anchor_2.
    let retry_anchor_after = dep.append_batch(
        batch_id_1.clone(),
        vec![delta_1.clone()],
        vec![payload_digest_1],
        &cx,
    )?;
    assert_eq!(retry_anchor_after, anchor_1);

    // 4. Drop and reopen: retry batch 1 still returns original anchor_1.
    drop(dep);
    let mut dep_reopened = ReferenceDeployment::open(&dir, "site:batch:idemp", &cx)?;
    let retry_reopened = dep_reopened.append_batch(
        batch_id_1.clone(),
        vec![delta_1.clone()],
        vec![payload_digest_1],
        &cx,
    )?;
    assert_eq!(retry_reopened, anchor_1);

    // 5. Conflicting content under existing batch_id_1 fails with BatchIdConflict.
    let conflicting_delta = EvidenceDelta {
        delta_id: "delta:batch:conflict".to_owned(),
        family: "sensor_capsule".to_owned(),
        object_id: ObjectId::parse("object:sensor:conflict")?,
        prior_generation: None,
        new_generation: 1,
        validity: sample_interval(500, 600)?,
        plane: Plane::Authority,
        payload_digest: payload_digest_1,
        witness_digest: None,
        operation_id: None,
    };
    // The offered digest is the digest of the offered content under the committed batch's
    // anchors, recomputed here independently of the deployment.
    let committed = dep_reopened.ledger().batches()[0].clone();
    assert_eq!(committed.batch_id, batch_id_1);
    let offered = EvidenceDeltaBatch {
        batch_id: batch_id_1.clone(),
        basis_anchor: committed.basis_anchor.clone(),
        new_anchor: committed.new_anchor.clone(),
        deltas: vec![conflicting_delta.clone()],
        children: vec![payload_digest_1],
        batch_digest: ContentDigest::sha256(b""),
    }
    .computed_digest();
    assert_ne!(offered, committed.batch_digest);
    let conflict_err = dep_reopened.append_batch(
        batch_id_1.clone(),
        vec![conflicting_delta],
        vec![payload_digest_1],
        &cx,
    );
    let conflict_refused = match conflict_err {
        Err(ReferenceError::DurableLedger(boxed)) => match *boxed {
            DurableLedgerError::BatchIdConflict {
                batch_id,
                committed_sequence,
                committed_digest,
                offered_digest,
            } => {
                assert_eq!(batch_id, batch_id_1);
                assert_eq!(committed_sequence, 1);
                assert_eq!(committed_digest, committed.batch_digest);
                assert_eq!(offered_digest, offered);
                true
            }
            other => return Err(format!("expected BatchIdConflict, got {other:?}").into()),
        },
        other => return Err(format!("expected a durable ledger refusal, got {other:?}").into()),
    };

    Record::new("append_batch_idempotency_and_conflict")
        .check("idempotent_after_reopen", true, retry_reopened == anchor_1)
        .check("conflict_refused", true, conflict_refused)
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep_reopened);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn capacity_limits_refusal_names_limit() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("capacity-limits")?;
    let cx = test_cx("capacity-limits")?;

    let dep = ReferenceDeployment::open(&dir, "site:capacity:test", &cx)?;

    // Spool object max exceeded.
    let huge_payload = vec![0_u8; 100];
    let custom_limits = DeploymentLimits {
        spool_object_max_bytes: 50,
        ..DeploymentLimits::standard()
    };
    drop(dep);
    let _ = fs::remove_dir_all(&dir);

    let mut dep_limited =
        ReferenceDeployment::open_with_limits(&dir, "site:capacity:test", custom_limits, &cx)?;

    let err = dep_limited.stage_payload(&huge_payload);
    match err {
        Err(ReferenceError::CapacityExceeded {
            limit,
            maximum,
            actual,
        }) => {
            assert_eq!(limit, "spool_object_max_bytes");
            assert_eq!(maximum, 50);
            assert_eq!(actual, 100);
            Record::new("capacity_limits_refusal_names_limit")
                .check("limit", "spool_object_max_bytes", limit)
                .check("maximum", 50_u64, maximum)
                .check("actual", 100_u64, actual)
                .emit_checked(started.elapsed().as_millis(), true);
        }
        other => return Err(format!("unexpected error: {other:?}").into()),
    }

    drop(dep_limited);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Builds a policy decision corroborated by two independent virtual cameras whose captures are
/// committed in an isolated temporary capture ledger, and stages the model receipts in the
/// deployment spool so the deployment can publish the event.
fn corroborated_decision(
    dep: &mut ReferenceDeployment,
    tag: &str,
    cx: &ReplayCx,
) -> Result<ReferencePolicyDecision, Box<dyn Error>> {
    let captures_path = std::env::temp_dir().join(format!(
        "fss-refdep-captures-{tag}-{}.journal",
        std::process::id()
    ));
    let _stale = fs::remove_file(&captures_path);
    let mut captures = DurableReferenceLedger::open(
        &captures_path,
        "site:refdep-captures",
        IncompleteTailPolicy::Reject,
    )?;
    let mut objects = InMemoryObjectStore::new(ObjectLimits::new(512, 8 * 1024 * 1024));
    let mut observations = Vec::new();
    for (name, seed) in [("alpha", 111), ("beta", 222)] {
        let spec = VirtualCameraSpec {
            capture_id: CapsuleId::parse(format!("capture:cam:{name}"))?,
            sensor_id: SensorId::parse(format!("sensor:cam:{name}"))?,
            seed,
            packet_count: 2,
            packet_bytes: 32,
            start_ns: 10_000,
            period_ns: 1_000_000,
            uncertainty_ns: 1_000,
        };
        let capture = run_reference_capture(
            &spec,
            &DeliveryPlan::identity(spec.packet_count)?,
            &mut objects,
            &mut captures,
        )?;
        let model = MockModelSpec::new(
            format!("mock:cam:{name}:v1"),
            MockModelScript::Fixed {
                label: MockSemanticLabel::PersonLike,
                probability: ProbabilityInterval::new(0.99, 1.0)?,
            },
        )?;
        let result = execute_mock_model(&model, &capture, &mut objects)?;
        observations.push(ReferenceModelObservation::new(
            result,
            format!("power:cam:{name}"),
            CaptureInterval::new(TimestampNs(10_000), TimestampNs(20_000))?,
        )?);
    }
    let decision = dep.evaluate_policy(
        EventId::parse("event:unknown-presence:deployment")?,
        observations,
        cx,
    )?;
    assert_eq!(decision.action, ReferencePolicyAction::PrepareAlert);
    for receipt in &decision.event.model_receipts {
        let staged = dep.stage_payload(objects.read_verified(*receipt)?)?;
        assert_eq!(staged, *receipt);
    }
    drop(captures);
    let _ = fs::remove_file(&captures_path);
    Ok(decision)
}

#[test]
fn simulated_alert_dispatch_and_duplicate_refusal() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("alert-dispatch")?;
    let cx = test_cx("alert-dispatch")?;

    let mut dep = ReferenceDeployment::open(&dir, "site:alert:dispatch", &cx)?;

    // A corroborated event published through the deployment, and an alert prepared against the
    // deployment's own authority ledger and durable effect journal.
    let decision = corroborated_decision(&mut dep, "alert-dispatch", &cx)?;
    let event_receipt = dep.publish_event(&decision, &cx)?;
    let plan = {
        let (effects, ledger) = dep.effects_and_ledger();
        effects.prepare_alert(PrepareAlertParams {
            decision: &decision,
            event_receipt: &event_receipt,
            authority: ledger,
            operation_id: OperationId::parse("op:alert:001")?,
            idempotency_key: IdempotencyKey::parse("idemp:alert:001")?,
            obligation_id: ObligationId::parse("ob:alert:001")?,
            channel: "simulated-channel".to_owned(),
            now: TimestampNs(1_700_000_000),
        })?
    };
    assert_eq!(dep.alert_provider().message_count(), 0);

    let t_commit = TimestampNs(1_700_000_001);
    let t_outcome = TimestampNs(1_700_000_002);

    // Dispatch alert through deployment.
    let receipt = dep.dispatch_alert(
        &plan,
        ReferenceProviderBehavior::Deliver,
        t_commit,
        t_outcome,
        &cx,
    )?;

    assert_eq!(receipt.state, EffectState::AdapterAccepted);
    assert_eq!(dep.alert_provider().message_count(), 1);

    // The same dispatch again is refused by the effect journal before the provider is touched:
    // the provider still holds exactly one message.
    let repeat = dep.dispatch_alert(
        &plan,
        ReferenceProviderBehavior::Deliver,
        t_commit,
        t_outcome,
        &cx,
    );
    let duplicate_refused = match repeat {
        Err(ReferenceError::DurableEffect(boxed)) => {
            let matched = matches!(
                *boxed,
                DurableEffectError::Contract(fss_core::ContractError::InvalidEffectTransition)
            );
            assert!(matched, "{boxed:?}");
            matched
        }
        other => {
            return Err(format!("expected a refused repeat dispatch, got {other:?}").into());
        }
    };
    assert_eq!(dep.alert_provider().message_count(), 1);
    let first_state = format!("{:?}", receipt.state);
    Record::new("simulated_alert_dispatch_and_duplicate_refusal")
        .check("first_state", "AdapterAccepted", first_state.as_str())
        .check(
            "provider_messages",
            1_usize,
            dep.alert_provider().message_count(),
        )
        .check("duplicate_refused", true, duplicate_refused)
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cooperative_cancellation_drains() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("cancellation")?;
    let cx = test_cx("cancellation")?;
    cx.request_cancellation();

    let cx_open = test_cx("cancellation-open")?;
    let mut dep = ReferenceDeployment::open(&dir, "site:cancel:test", &cx_open)?;
    let slot = SlotName::parse("slot-cancel")?;

    let res = dep.stage_and_publish(&slot, &[b"payload"], &cx);
    assert!(cx.is_drain_completed());
    match res {
        Err(ReferenceError::CancellationRequested { stage }) => {
            assert_eq!(stage, "stage_objects");
            Record::new("cooperative_cancellation_drains")
                .check("stage", "stage_objects", stage)
                .check("drain_completed", true, cx.is_drain_completed())
                .emit_checked(started.elapsed().as_millis(), true);
        }
        Err(other) => return Err(format!("unexpected cancellation error: {other:?}").into()),
        Ok(_) => return Err("expected cancellation to fail operation".into()),
    }

    drop(dep);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn exported_constants_and_tables_integrity() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    // 10 = 9 + FAMILY_FILE_IMPORT (fss-2h5zq.23).
    // 11 = 10 + FAMILY_COVERAGE_WITNESS (fss-fnrgr).
    // 12 = 11 + FAMILY_PRIVACY_MASK_POLICY (fss-bgqkd).
    // 15 = 12 + FAMILY_DELETION_{RECORD,TOMBSTONE,COMPLETION} (fss-x4a.9.7).
    // 16 = 15 + FAMILY_EVIDENCE_HOLD (owner evidence holds, 83f58e5).
    // 17 = 16 + the irreversible current-format deployment restore fence.
    // 19 = 17 + retained historical diagnostics + owner-enrolled network observations.
    // 20 = 19 + the owner's exact calibration withdrawal.
    // 21 = 20 + approved per-sensor retention policy generations.
    // 22 = 21 + native bounded observer lifecycle and receipt metadata.
    assert_eq!(KNOWN_LEDGER_DELTA_FAMILIES.len(), 22);
    assert!(
        KNOWN_LEDGER_DELTA_FAMILIES
            .contains(&fss_reference::observer_cognition::retained::OBSERVER_EVENT_FAMILY)
    );
    assert!(
        KNOWN_LEDGER_DELTA_FAMILIES
            .contains(&fss_reference::reference_deployment::FAMILY_RETENTION_POLICY)
    );
    assert!(
        KNOWN_LEDGER_DELTA_FAMILIES
            .contains(&fss_reference::reference_deployment::FAMILY_CALIBRATION_INVALIDATION)
    );
    assert!(
        KNOWN_LEDGER_DELTA_FAMILIES
            .contains(&fss_reference::discovery::retained_liveness::FAMILY_SENSOR_LIVENESS)
    );
    assert!(
        KNOWN_LEDGER_DELTA_FAMILIES
            .contains(&fss_reference::ingest::historical_health::FAMILY_HISTORICAL_HEALTH)
    );
    assert!(
        KNOWN_LEDGER_DELTA_FAMILIES
            .contains(&fss_reference::deployment_backup::FAMILY_RESTORE_FENCE)
    );
    for family in KNOWN_LEDGER_DELTA_FAMILIES {
        assert!(!family.is_empty());
    }

    // The standard limits are mutually consistent for the publisher and its spool.
    DeploymentLimits::standard()
        .to_publication_limits()
        .validate()?;

    assert_eq!(DEPLOYMENT_CANCEL_STAGES.len(), 14);
    for stage in DEPLOYMENT_CANCEL_STAGES {
        assert!(!stage.is_empty());
    }

    for point in [
        fss_publication::PublishCutPoint::AfterChildrenVerified,
        fss_publication::PublishCutPoint::AfterManifestBody,
        fss_publication::PublishCutPoint::AfterRootTempWrite,
        fss_publication::PublishCutPoint::AfterRootRename,
    ] {
        let err: ReferenceError =
            fss_publication::LocalPublicationError::Cancelled { point }.into();
        match err {
            ReferenceError::CancellationRequested { stage } => {
                assert!(DEPLOYMENT_CANCEL_STAGES.contains(&stage));
            }
            other => return Err(format!("expected CancellationRequested, got {other:?}").into()),
        }
    }
    Record::new("exported_constants_and_tables_integrity")
        .check("families", 22_usize, KNOWN_LEDGER_DELTA_FAMILIES.len())
        .check("cancel_stages", 14_usize, DEPLOYMENT_CANCEL_STAGES.len())
        .emit_checked(started.elapsed().as_millis(), true);
    Ok(())
}

/// Exhaustive match over every [`PublishCutPoint`] (no wildcard arm): crash injection at each cut
/// point reports the literal root and orphaned-temp state on reopen and leaves the ledger empty.
fn verify_publish_cut_point(point: PublishCutPoint) -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let (step, expect_before, expect_after, expect_orphan_temp) = match point {
        PublishCutPoint::AfterChildrenVerified => {
            ("publish_cut_after_children_verified", None, None, false)
        }
        PublishCutPoint::AfterManifestBody => {
            ("publish_cut_after_manifest_body", None, None, false)
        }
        PublishCutPoint::AfterRootTempWrite => {
            ("publish_cut_after_root_temp_write", None, None, true)
        }
        PublishCutPoint::AfterRootRename => (
            "publish_cut_after_root_rename",
            Some(LocalPublicationState::Visible),
            Some(LocalPublicationState::Durable),
            false,
        ),
    };
    let dir = temp_deployment_dir(step)?;
    let cx = test_cx(step)?;
    let slot = SlotName::parse("slot-cut")?;
    let observed_before = {
        let mut dep = ReferenceDeployment::open(&dir, "site:refdep:cut", &cx)?;
        let payload = dep.stage_payload(b"cut-point-payload")?;
        let manifest = ObjectManifest::new("slot-cut", [payload], None)?;
        dep.publisher_mut().inject_crash_at(point);
        let err = match dep.publish_and_commit(&slot, &manifest, sample_interval(1, 2)?, &cx) {
            Err(e) => e,
            Ok(_) => return Err(format!("{step}: expected injected crash").into()),
        };
        match err {
            ReferenceError::LocalPublication(boxed) => {
                assert_eq!(*boxed, LocalPublicationError::InjectedCrash { point });
            }
            other => return Err(format!("{step}: unexpected error {other:?}").into()),
        }
        let before = dep.publisher().root(&slot).map(|r| r.state);
        assert_eq!(before, expect_before);
        assert!(dep.ledger().batches().is_empty());
        before
    };
    let mut dep2 = ReferenceDeployment::open(&dir, "site:refdep:cut", &cx)?;
    let observed_after = dep2.publisher().root(&slot).map(|r| r.state);
    let expected_temps = if expect_orphan_temp {
        vec![
            PathBuf::from(LOCAL_ROOTS_DIR)
                .join(format!("slot-cut{ROOT_RECORD_SUFFIX}{ROOT_TEMP_SUFFIX}")),
        ]
    } else {
        Vec::new()
    };
    let observed_temps = dep2.recovery_report().orphaned_temps.clone();
    let pending_count = dep2.reconcile()?.pending.len();
    let expected_pending = usize::from(expect_after.is_some());
    assert_eq!(observed_after, expect_after);
    assert_eq!(observed_temps, expected_temps);
    assert!(dep2.ledger().batches().is_empty());
    assert_eq!(pending_count, expected_pending);

    let expect_before_label = format!("{expect_before:?}");
    let observed_before_label = format!("{observed_before:?}");
    let after_label = format!("{observed_after:?}");
    let expect_after_label = format!("{expect_after:?}");
    Record::new(step)
        .check(
            "root_before_reopen",
            expect_before_label.as_str(),
            observed_before_label.as_str(),
        )
        .check(
            "root_after_reopen",
            expect_after_label.as_str(),
            after_label.as_str(),
        )
        .check(
            "orphan_temp_matches",
            true,
            observed_temps == expected_temps,
        )
        .check("ledger_batches", 0_usize, dep2.ledger().batches().len())
        .check("pending_roots", expected_pending, pending_count)
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn publish_cut_after_children_verified() -> Result<(), Box<dyn Error>> {
    verify_publish_cut_point(PublishCutPoint::AfterChildrenVerified)
}

#[test]
fn publish_cut_after_manifest_body() -> Result<(), Box<dyn Error>> {
    verify_publish_cut_point(PublishCutPoint::AfterManifestBody)
}

#[test]
fn publish_cut_after_root_temp_write() -> Result<(), Box<dyn Error>> {
    verify_publish_cut_point(PublishCutPoint::AfterRootTempWrite)
}

#[test]
fn publish_cut_after_root_rename() -> Result<(), Box<dyn Error>> {
    verify_publish_cut_point(PublishCutPoint::AfterRootRename)
}

/// Exhaustive match over [`LedgerCutPoint`] (no wildcard arm): crashing after the root is durable
/// surfaces as pending in `reconcile()` rather than silently visible, and recommit closes it cleanly.
fn verify_ledger_cut_point(point: LedgerCutPoint) -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let step = match point {
        LedgerCutPoint::AfterRootDurable => "ledger_cut_after_root_durable",
    };
    let dir = temp_deployment_dir(step)?;
    let cx = test_cx(step)?;
    let slot = SlotName::parse("slot-ledger-cut")?;
    let manifest = {
        let mut dep = ReferenceDeployment::open(&dir, "site:refdep:lcut", &cx)?;
        let payload = dep.stage_payload(b"ledger-cut-payload")?;
        let manifest = ObjectManifest::new("slot-ledger-cut", [payload], None)?;
        let mut lp = dep.ledgered_publisher();
        lp.inject_crash_at(point);
        let res = lp.publish_and_commit(&slot, &manifest, sample_interval(1, 2)?);
        assert!(res.is_err(), "{step}: injected crash must fail");
        manifest
    };
    let mut dep2 = ReferenceDeployment::open(&dir, "site:refdep:lcut", &cx)?;
    let rec_before = dep2.reconcile()?;
    assert_eq!(rec_before.pending.len(), 1);
    assert!(!rec_before.is_clean());
    assert!(dep2.ledger().batches().is_empty());

    let committed = dep2.publish_and_commit(&slot, &manifest, sample_interval(1, 2)?, &cx)?;
    assert_eq!(committed.outcome, RootLedgerOutcome::Committed);
    let rec_after = dep2.reconcile()?;
    assert!(rec_after.is_clean());
    drop(dep2);

    let mut dep3 = ReferenceDeployment::reopen(&dir, "site:refdep:lcut", &cx)?;
    let unreferenced = dep3.recovery_report().unreferenced_objects.len();
    let clean = dep3.reconcile()?.is_clean();
    assert_eq!(unreferenced, 0);
    assert!(clean);

    Record::new(step)
        .check("pending_before_recommit", 1_usize, rec_before.pending.len())
        .check("reconcile_clean_after", true, clean)
        .check("unreferenced_objects", 0_usize, unreferenced)
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep3);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn ledger_cut_after_root_durable() -> Result<(), Box<dyn Error>> {
    verify_ledger_cut_point(LedgerCutPoint::AfterRootDurable)
}

const fn append_phase_step(phase: AppendPhase) -> &'static str {
    match phase {
        AppendPhase::BodyWrite => "append_phase_body_write",
        AppendPhase::BodySync => "append_phase_body_sync",
        AppendPhase::CommitWrite => "append_phase_commit_write",
        AppendPhase::CommitSync => "append_phase_commit_sync",
        AppendPhase::ReconcileRead => "append_phase_reconcile_read",
        AppendPhase::ReconcileTruncate => "append_phase_reconcile_truncate",
        AppendPhase::ReconcileSync => "append_phase_reconcile_sync",
        AppendPhase::ReconcileSeek => "append_phase_reconcile_seek",
    }
}

/// Exhaustive match over all 8 [`AppendPhase`] variants (no wildcard arm) following the round-3
/// contract for `fss-2h5zq.10`.
fn verify_append_phase(phase: AppendPhase) -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let step = append_phase_step(phase);
    match phase {
        AppendPhase::BodyWrite | AppendPhase::BodySync => {
            let dir = temp_deployment_dir(step)?;
            let cx = test_cx(step)?;
            let site = format!("site:refdep:{step}");
            let (p2, committed_len_before, last_root_before) = {
                let mut dep = ReferenceDeployment::open(&dir, &site, &cx)?;
                let slot = SlotName::parse("slot-base")?;
                let p1 = dep.stage_payload(b"base-payload")?;
                let m1 = ObjectManifest::new("slot-base", [p1], None)?;
                dep.publish_and_commit(&slot, &m1, sample_interval(1, 2)?, &cx)?;
                let p2 = dep.stage_payload(b"phase-fault-payload")?;
                let ledger_path = dir.join("ledger/journal.fssj");
                let len = fs::metadata(&ledger_path)?.len();
                let root = inspect_journal(&ledger_path)?.last_root();
                (p2, len, root)
            };
            let ledger_path = dir.join("ledger/journal.fssj");
            {
                let mut ledger = DurableReferenceLedger::open(
                    &ledger_path,
                    &site,
                    IncompleteTailPolicy::Reject,
                )?;
                let batch = ledger.prepare_batch(
                    BatchId::parse("batch:authority:phase-body")?,
                    vec![EvidenceDelta {
                        delta_id: "delta:phase:body".to_owned(),
                        family: "sensor_capsule".to_owned(),
                        object_id: ObjectId::parse("object:phase:body")?,
                        prior_generation: None,
                        new_generation: 1,
                        validity: sample_interval(10, 20)?,
                        plane: Plane::Authority,
                        payload_digest: p2,
                        witness_digest: None,
                        operation_id: None,
                    }],
                    vec![p2],
                )?;
                ledger.fail_journal_after_phase(phase);
                let res = ledger.append(batch);
                assert!(matches!(
                    res,
                    Err(DurableLedgerError::Journal(
                        JournalError::AppendIndeterminate { phase: got, .. }
                    )) if got == phase
                ));
            }
            let reopen_err = match ReferenceDeployment::open(&dir, &site, &cx) {
                Err(e) => e,
                Ok(_) => return Err(format!("{step}: expected IncompleteJournalTail").into()),
            };
            let rejected_incomplete_tail = matches!(
                reopen_err,
                ReferenceError::IncompleteJournalTail { ref path, .. } if path == &ledger_path
            );
            assert!(rejected_incomplete_tail);
            let receipt = ReferenceDeployment::open_for_recovery(
                &dir,
                RecoveryAction::TruncateIncompleteLedgerTail,
                &cx,
            )?;
            let (rec_committed, truncated_bytes, root_preserved) = match receipt {
                RecoveryReceipt::TruncatedLedgerTail {
                    committed_len,
                    truncated_bytes,
                    last_root_before: rb,
                    last_root_after: ra,
                    ..
                } => (
                    committed_len,
                    truncated_bytes,
                    rb == ra && rb == last_root_before,
                ),
                other => return Err(format!("{step}: unexpected receipt {other:?}").into()),
            };
            assert_eq!(rec_committed, committed_len_before);
            assert!(truncated_bytes > 0);
            assert!(root_preserved);
            let dep2 = ReferenceDeployment::open(&dir, &site, &cx)?;
            assert_eq!(dep2.ledger().batches().len(), 1);
            Record::new(step)
                .check("reject_incomplete_tail", true, rejected_incomplete_tail)
                .check("committed_len", committed_len_before, rec_committed)
                .check("last_root_preserved", true, root_preserved)
                .check("reopen_batches", 1_usize, dep2.ledger().batches().len())
                .emit_checked(started.elapsed().as_millis(), true);
            drop(dep2);
            let _ = fs::remove_dir_all(&dir);
        }
        AppendPhase::CommitWrite | AppendPhase::CommitSync => {
            let dir = temp_deployment_dir(step)?;
            let cx = test_cx(step)?;
            let site = format!("site:refdep:{step}");
            let p2 = {
                let mut dep = ReferenceDeployment::open(&dir, &site, &cx)?;
                let slot = SlotName::parse("slot-base")?;
                let p1 = dep.stage_payload(b"base-payload")?;
                let m1 = ObjectManifest::new("slot-base", [p1], None)?;
                dep.publish_and_commit(&slot, &m1, sample_interval(1, 2)?, &cx)?;
                dep.stage_payload(b"phase-commit-payload")?
            };
            let batch_id = BatchId::parse("batch:authority:phase-commit")?;
            let delta = EvidenceDelta {
                delta_id: "delta:phase:commit".to_owned(),
                family: "sensor_capsule".to_owned(),
                object_id: ObjectId::parse("object:phase:commit")?,
                prior_generation: None,
                new_generation: 1,
                validity: sample_interval(10, 20)?,
                plane: Plane::Authority,
                payload_digest: p2,
                witness_digest: None,
                operation_id: None,
            };
            let ledger_path = dir.join("ledger/journal.fssj");
            {
                let mut ledger = DurableReferenceLedger::open(
                    &ledger_path,
                    &site,
                    IncompleteTailPolicy::Reject,
                )?;
                let batch =
                    ledger.prepare_batch(batch_id.clone(), vec![delta.clone()], vec![p2])?;
                ledger.fail_journal_after_phase(phase);
                let res = ledger.append(batch);
                assert!(matches!(
                    res,
                    Err(DurableLedgerError::Journal(
                        JournalError::AppendIndeterminate { phase: got, .. }
                    )) if got == phase
                ));
            }
            // Reopen with Reject succeeds and the committed batch is visible.
            let mut dep2 = ReferenceDeployment::open(&dir, &site, &cx)?;
            assert_eq!(dep2.ledger().batches().len(), 2);
            let committed_anchor = dep2.current_anchor().clone();
            let journal_before_retry = fs::read(&ledger_path)?;
            let retry_anchor = dep2.append_batch(batch_id, vec![delta], vec![p2], &cx)?;
            let journal_after_retry = fs::read(&ledger_path)?;
            assert_eq!(retry_anchor, committed_anchor);
            assert_eq!(dep2.ledger().batches().len(), 2);
            assert_eq!(journal_before_retry, journal_after_retry);
            Record::new(step)
                .check(
                    "batch_visible_on_reject_reopen",
                    2_usize,
                    dep2.ledger().batches().len(),
                )
                .check(
                    "idempotent_retry_anchor_equal",
                    true,
                    retry_anchor == committed_anchor,
                )
                .check(
                    "retry_appends_nothing",
                    true,
                    journal_before_retry == journal_after_retry,
                )
                .emit_checked(started.elapsed().as_millis(), true);
            drop(dep2);
            let _ = fs::remove_dir_all(&dir);
        }
        AppendPhase::ReconcileRead
        | AppendPhase::ReconcileTruncate
        | AppendPhase::ReconcileSync
        | AppendPhase::ReconcileSeek => {
            Record::new(step)
                .check("status", "not_applicable", "not_applicable")
                .check(
                    "reason",
                    "no injection hook in fss-ledger",
                    "no injection hook in fss-ledger",
                )
                .emit_checked(started.elapsed().as_millis(), true);
        }
    }
    Ok(())
}

#[test]
fn append_phase_body_write() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::BodyWrite)
}

#[test]
fn append_phase_body_sync() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::BodySync)
}

#[test]
fn append_phase_commit_write() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::CommitWrite)
}

#[test]
fn append_phase_commit_sync() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::CommitSync)
}

#[test]
fn append_phase_reconcile_read() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::ReconcileRead)
}

#[test]
fn append_phase_reconcile_truncate() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::ReconcileTruncate)
}

#[test]
fn append_phase_reconcile_sync() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::ReconcileSync)
}

#[test]
fn append_phase_reconcile_seek() -> Result<(), Box<dyn Error>> {
    verify_append_phase(AppendPhase::ReconcileSeek)
}

/// A lost provider ACK leaves the operation and obligation indeterminate after a cold reopen.
#[test]
fn lost_ack_indeterminate_after_reopen() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("lost-ack-reopen")?;
    let cx = test_cx("lost-ack-reopen")?;
    let op_id = OperationId::parse("op:alert:lost-ack")?;

    {
        let mut dep = ReferenceDeployment::open(&dir, "site:alert:lost-ack", &cx)?;
        let decision = corroborated_decision(&mut dep, "lost-ack-reopen", &cx)?;
        let event_receipt = dep.publish_event(&decision, &cx)?;
        let plan = {
            let (effects, ledger) = dep.effects_and_ledger();
            effects.prepare_alert(PrepareAlertParams {
                decision: &decision,
                event_receipt: &event_receipt,
                authority: ledger,
                operation_id: op_id.clone(),
                idempotency_key: IdempotencyKey::parse("idemp:alert:lost-ack")?,
                obligation_id: ObligationId::parse("ob:alert:lost-ack")?,
                channel: "simulated-channel".to_owned(),
                now: TimestampNs(1_700_000_000),
            })?
        };
        let receipt = dep.dispatch_alert(
            &plan,
            ReferenceProviderBehavior::LoseAckAfterDelivery,
            TimestampNs(1_700_000_001),
            TimestampNs(1_700_000_002),
            &cx,
        )?;
        assert_eq!(receipt.state, EffectState::Indeterminate);
        assert_eq!(dep.alert_provider().message_count(), 1);
    }

    let dep2 = ReferenceDeployment::reopen(&dir, "site:alert:lost-ack", &cx)?;
    let persisted = dep2
        .effects()
        .operation(&op_id)
        .ok_or("lost-ack operation missing after reopen")?;
    assert_eq!(persisted.state, EffectState::Indeterminate);
    let state_label = format!("{:?}", persisted.state);
    Record::new("lost_ack_indeterminate_after_reopen")
        .check("state_after_reopen", "Indeterminate", state_label.as_str())
        .emit_checked(started.elapsed().as_millis(), true);

    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Effect incomplete tail built from the leading 28 bytes of a real valid effect record appended
/// after a committed prepared-alert record: Reject open fails typed, recovery truncates back to
/// the exact non-zero committed prefix without changing `last_root`, and reopen preserves the
/// committed effect.
#[test]
fn effect_incomplete_tail_truncate() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("effect-tail")?;
    let cx = test_cx("effect-tail")?;
    let committed_op = OperationId::parse("op:effect:committed")?;
    let valid_effect_bytes = {
        let mut dep = ReferenceDeployment::open(&dir, "site:effect:tail", &cx)?;
        let decision = corroborated_decision(&mut dep, "effect-tail", &cx)?;
        let event_receipt = dep.publish_event(&decision, &cx)?;
        let (effects, ledger) = dep.effects_and_ledger();
        let _plan = effects.prepare_alert(PrepareAlertParams {
            decision: &decision,
            event_receipt: &event_receipt,
            authority: ledger,
            operation_id: committed_op.clone(),
            idempotency_key: IdempotencyKey::parse("idemp:effect:committed")?,
            obligation_id: ObligationId::parse("ob:effect:committed")?,
            channel: "simulated-channel".to_owned(),
            now: TimestampNs(1_700_000_000),
        })?;
        drop(dep);
        fs::read(dir.join("effects/journal.fssj"))?
    };
    assert!(valid_effect_bytes.len() > 28);
    let leading_prefix = &valid_effect_bytes[..28];

    let effect_path = dir.join("effects/journal.fssj");
    let committed_before = fs::metadata(&effect_path)?.len();
    assert!(committed_before > 0);
    let root_before = inspect_journal(&effect_path)?.last_root();
    {
        let mut f = OpenOptions::new().append(true).open(&effect_path)?;
        f.write_all(leading_prefix)?;
        f.flush()?;
    }
    let open_err = ReferenceDeployment::open(&dir, "site:effect:tail", &cx);
    let rejected_tail = matches!(
        open_err,
        Err(ReferenceError::IncompleteJournalTail { ref path, .. }) if path == &effect_path
    );
    assert!(rejected_tail);
    let receipt = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::TruncateIncompleteEffectTail,
        &cx,
    )?;
    let (observed_committed, observed_truncated, root_preserved) = match receipt {
        RecoveryReceipt::TruncatedEffectTail {
            committed_len,
            truncated_bytes,
            last_root_before,
            last_root_after,
            ..
        } => (
            committed_len,
            truncated_bytes,
            last_root_before == last_root_after && last_root_before == root_before,
        ),
        other => return Err(format!("unexpected effect tail receipt: {other:?}").into()),
    };
    assert_eq!(observed_committed, committed_before);
    assert_eq!(observed_truncated, 28);
    assert!(root_preserved);
    let dep2 = ReferenceDeployment::open(&dir, "site:effect:tail", &cx)?;
    let op_preserved = dep2.effects().operation(&committed_op).is_some();
    assert!(op_preserved);
    Record::new("effect_incomplete_tail_truncate")
        .check("rejected_tail", true, rejected_tail)
        .check("committed_len", committed_before, observed_committed)
        .check("truncated_bytes", 28_u64, observed_truncated)
        .check("last_root_preserved", true, root_preserved)
        .check("committed_op_preserved", true, op_preserved)
        .emit_checked(started.elapsed().as_millis(), true);
    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Effect sealed repair after a committed effect record: mismatched plan digest is refused without
/// mutating the journal; matching plan digest quarantines foreign bytes to the exact sidecar path
/// and reopen preserves the committed effect.
#[test]
fn effect_sealed_repair_and_mismatch() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("effect-repair")?;
    let cx = test_cx("effect-repair")?;
    let committed_op = OperationId::parse("op:effect:repair-committed")?;
    {
        let mut dep = ReferenceDeployment::open(&dir, "site:effect:repair", &cx)?;
        let decision = corroborated_decision(&mut dep, "effect-repair", &cx)?;
        let event_receipt = dep.publish_event(&decision, &cx)?;
        let (effects, ledger) = dep.effects_and_ledger();
        let _plan = effects.prepare_alert(PrepareAlertParams {
            decision: &decision,
            event_receipt: &event_receipt,
            authority: ledger,
            operation_id: committed_op.clone(),
            idempotency_key: IdempotencyKey::parse("idemp:effect:repair")?,
            obligation_id: ObligationId::parse("ob:effect:repair")?,
            channel: "simulated-channel".to_owned(),
            now: TimestampNs(1_700_000_000),
        })?;
    }
    let effect_path = dir.join("effects/journal.fssj");
    let committed_before = fs::metadata(&effect_path)?.len();
    assert!(committed_before > 0);
    let foreign_bytes = b"foreign-effect-trailing-bytes-not-a-record";
    {
        let mut f = OpenOptions::new().append(true).open(&effect_path)?;
        f.write_all(foreign_bytes)?;
        f.flush()?;
    }
    let plan = doctor_path(&effect_path)?.plan(&effect_path)?;
    let before = fs::read(&effect_path)?;
    let wrong = ContentDigest::sha256(b"wrong-effect-plan");
    let mismatch = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedEffectRepair { plan_digest: wrong },
        &cx,
    );
    let mismatch_refused = matches!(
        mismatch,
        Err(ReferenceError::PlanDigestMismatch { expected, actual })
            if expected == wrong && actual == plan.plan_digest()
    );
    assert!(mismatch_refused);
    assert_eq!(fs::read(&effect_path)?, before);

    let applied = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedEffectRepair {
            plan_digest: plan.plan_digest(),
        },
        &cx,
    )?;
    let observed_committed = match applied {
        RecoveryReceipt::AppliedEffectRepair(receipt) => {
            assert_eq!(receipt.quarantined_length(), foreign_bytes.len() as u64);
            receipt.committed_len()
        }
        other => return Err(format!("unexpected effect repair receipt: {other:?}").into()),
    };
    assert_eq!(observed_committed, committed_before);
    let sidecar = quarantine_path_for(&effect_path, ContentDigest::sha256(foreign_bytes));
    assert!(sidecar.is_file());
    assert_eq!(fs::read(&sidecar)?, foreign_bytes);
    let dep2 = ReferenceDeployment::open(&dir, "site:effect:repair", &cx)?;
    let op_preserved = dep2.effects().operation(&committed_op).is_some();
    assert!(op_preserved);
    Record::new("effect_sealed_repair_and_mismatch")
        .check("mismatch_refused", true, mismatch_refused)
        .check("committed_len", committed_before, observed_committed)
        .check("sidecar_exists", true, sidecar.is_file())
        .check("committed_op_preserved", true, op_preserved)
        .emit_checked(started.elapsed().as_millis(), true);
    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Resumed apply after a simulated crash between quarantine rename and journal truncation:
/// pre-placed byte-identical sidecar is reused cleanly and the deployment reopens.
#[test]
fn ledger_resumed_apply_after_quarantine_rename() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("resumed-apply")?;
    let cx = test_cx("resumed-apply")?;
    drop(ReferenceDeployment::open(&dir, "site:resumed:apply", &cx)?);
    let ledger_path = dir.join("ledger/journal.fssj");
    let foreign_bytes = b"foreign-bytes-quarantined-before-crash";
    {
        let mut f = OpenOptions::new().append(true).open(&ledger_path)?;
        f.write_all(foreign_bytes)?;
        f.flush()?;
    }
    let plan = doctor_path(&ledger_path)?.plan(&ledger_path)?;
    let sidecar = quarantine_path_for(&ledger_path, ContentDigest::sha256(foreign_bytes));
    // Simulate crash right after quarantine rename, before truncation: identical sidecar exists.
    fs::write(&sidecar, foreign_bytes)?;
    let applied = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedLedgerRepair {
            plan_digest: plan.plan_digest(),
        },
        &cx,
    )?;
    let applied_ok = matches!(applied, RecoveryReceipt::AppliedLedgerRepair(_));
    assert!(applied_ok);
    assert_eq!(fs::read(&sidecar)?, foreign_bytes);
    let dep2 = ReferenceDeployment::open(&dir, "site:resumed:apply", &cx)?;
    assert_eq!(dep2.site_lineage(), "site:resumed:apply");
    Record::new("ledger_resumed_apply_after_quarantine_rename")
        .check("reused_identical_sidecar", true, sidecar.is_file())
        .check("reopen_lineage", "site:resumed:apply", dep2.site_lineage())
        .emit_checked(started.elapsed().as_millis(), true);
    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Plan computed read-only while a writer holds `objects/LOCK` is refused at apply with
/// `DeploymentLocked` and leaves the journal byte-identical.
#[test]
fn locked_apply_refused_untouched() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("locked-apply")?;
    let cx = test_cx("locked-apply")?;
    drop(ReferenceDeployment::open(&dir, "site:locked:apply", &cx)?);
    let ledger_path = dir.join("ledger/journal.fssj");
    {
        let mut f = OpenOptions::new().append(true).open(&ledger_path)?;
        f.write_all(b"foreign-bytes-while-writer-locked")?;
        f.flush()?;
    }
    let before = fs::read(&ledger_path)?;
    let held_publisher = LocalRootPublisher::open(
        dir.join("objects"),
        DeploymentLimits::standard().to_publication_limits(),
    )?;
    let plan = doctor_path(&ledger_path)?.plan(&ledger_path)?;
    let locked_err = ReferenceDeployment::open_for_recovery(
        &dir,
        RecoveryAction::ApplySealedLedgerRepair {
            plan_digest: plan.plan_digest(),
        },
        &cx,
    );
    let is_locked = matches!(locked_err, Err(ReferenceError::DeploymentLocked { .. }));
    assert!(is_locked);
    let after = fs::read(&ledger_path)?;
    assert_eq!(before, after);
    Record::new("locked_apply_refused_untouched")
        .check("deployment_locked", true, is_locked)
        .check("journal_unchanged", true, before == after)
        .emit_checked(started.elapsed().as_millis(), true);
    drop(held_publisher);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

/// Atomic `LAYOUT` ignores and cleans up leftover `LAYOUT.tmp.*` files on both initial creation
/// and subsequent reopen while keeping `LAYOUT` intact.
#[test]
fn layout_atomic_ignores_stale_temp() -> Result<(), Box<dyn Error>> {
    let started = Instant::now();
    let dir = temp_deployment_dir("atomic-layout-temp")?;
    let cx = test_cx("atomic-layout-temp")?;
    let stale_temp_1 = dir.join("LAYOUT.tmp.99999");
    fs::write(
        &stale_temp_1,
        b"schema=fss.reference_deployment.layout.v1\ntruncated",
    )?;
    let dep = ReferenceDeployment::open(&dir, "site:atomic:layout", &cx)?;
    let cleaned_on_init = !stale_temp_1.exists();
    assert!(cleaned_on_init);
    assert!(dir.join(DEPLOYMENT_LAYOUT_FILENAME).is_file());
    drop(dep);

    let stale_temp_2 = dir.join("LAYOUT.tmp.88888");
    fs::write(&stale_temp_2, b"truncated-reopen-temp")?;
    let dep2 = ReferenceDeployment::open(&dir, "site:atomic:layout", &cx)?;
    let cleaned_on_reopen = !stale_temp_2.exists();
    assert!(cleaned_on_reopen);
    assert!(dir.join(DEPLOYMENT_LAYOUT_FILENAME).is_file());
    Record::new("layout_atomic_ignores_stale_temp")
        .check("stale_temp_cleaned_on_init", true, cleaned_on_init)
        .check("stale_temp_cleaned_on_reopen", true, cleaned_on_reopen)
        .check(
            "layout_written",
            true,
            dir.join(DEPLOYMENT_LAYOUT_FILENAME).is_file(),
        )
        .emit_checked(started.elapsed().as_millis(), true);
    drop(dep2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
