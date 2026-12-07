#![forbid(unsafe_code)]
//! Actual CLI execution over native storage. Signing secrets are deliberately absent, so
//! every transport refusal occurs before DNS or socket access; no notification is sent.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::effect::EffectAuthority;
use fss_core::{
    CanonicalDecode, CaptureInterval, EffectIntent, EffectJournalTransition, EventEvidence,
    EventHypothesis, EventId, EventKind, EventState, EvidenceClass, EvidenceEdgeRelation,
    ProbabilityInterval, RuntimeGrant, SensorId, StreamId,
};
use fss_daemon::notification_delivery::{
    MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES, NATIVE_NOTIFICATION_EFFECT_CLASS,
    NATIVE_NOTIFICATION_JOURNAL, NativeNotificationPlan, NativeWebhookRoute,
};
use fss_daemon::notification_outbox::NotificationCandidate;
use fss_daemon::{CameraAdapterKind, CameraFrame, DaemonRegionTree};
use fss_pack::MediaCodec;
use fss_projection_store::{CoverageStatus, SensorLivenessStatus};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::notify::ERR_NOTIFY_VAULT_001;
use fss_reference::notify::NotifyPayload;
use fss_reference::notify::escalation::compute_notification_request_digest;
use fss_reference::{DurableEffectJournal, ReferencePolicyAction, policy_decision_path};
use fss_vault::{KdfParams, LabEntropy, SecretBytes, SecretId};

use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fixture {
    root: PathBuf,
    manifest: SiteManifest,
    events: Vec<EventId>,
}

impl Fixture {
    fn new(count: usize) -> TestResult<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "fss-alert-outbox-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let manifest = SiteManifest::parse_json(
            r#"{
                "schema":"fss.site_manifest.v1", "site_id":"site-outbox-cli",
                "ring_cap_bytes":1048576, "retain_hot_ns":1000000,
                "soft_watermark_pct":75, "hard_watermark_pct":95,
                "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
                "cameras":[
                    {"sensor_id":"sensor:batch-a","adapter":"synthetic","endpoint":"synthetic://batch-a","zone_id":"yard","dimensions":[32,32],"failure_domains":["power:a"],"gop_frames":1},
                    {"sensor_id":"sensor:batch-b","adapter":"synthetic","endpoint":"synthetic://batch-b","zone_id":"yard","dimensions":[32,32],"failure_domains":["power:b"],"gop_frames":1}
                ]
            }"#,
        )?;
        let mut fixture = Self {
            root,
            manifest,
            events: Vec::new(),
        };
        let regions = fixture.regions()?;
        let mut storage = StorageEngine::open(&fixture.manifest, Some(&fixture.root))?;
        let mut evidence = Vec::new();
        for (index, sensor) in fixture.sensors()?.into_iter().enumerate() {
            let pixels = vec![index as u8 + 1; 32 * 32];
            let mut encoded_payload = b"FSSA".to_vec();
            encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
            encoded_payload.extend_from_slice(&1_u64.to_be_bytes());
            encoded_payload.extend_from_slice(&pixels);
            let source_digest = ContentDigest::sha256(&encoded_payload);
            storage
                .ingest_frame(
                    Arc::new(CameraFrame {
                        sensor_id: sensor.clone(),
                        stream_generation: 1,
                        stream_id: StreamId::parse(format!("stream:batch-{index}:g1"))?,
                        sequence: 1,
                        media_pts_ns: 10 + index as i128,
                        host_receive_ns: 10 + index as i128,
                        rtt_jitter_ns: 0,
                        node_clock_uncertainty_ns: 0,
                        codec: MediaCodec::H264,
                        is_keyframe: true,
                        discontinuity_before: false,
                        dimensions: [32, 32],
                        encoded_payload,
                        pixels: FramePixelInput::Luma { pixels },
                        source_digest,
                        zone_id: "yard".to_owned(),
                        synthetic_detections: Vec::new(),
                    }),
                    CameraAdapterKind::Synthetic,
                    1,
                    regions.storage_ledger_cx(),
                    regions.region_tree(),
                )?
                .ok_or("fixture GOP did not publish")?;
            storage.commit_coverage_and_liveness(
                &sensor,
                "yard",
                CoverageStatus::Covered,
                SensorLivenessStatus::Online,
                0,
                TimestampNs(10),
                TimestampNs(11),
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
            evidence.push(EventEvidence {
                digest: ContentDigest::sha256(format!("batch observation {sensor}").as_bytes()),
                class: EvidenceClass::Derived,
                failure_domain: format!("power:{}", if index == 0 { "a" } else { "b" }),
                supports: true,
                relation: EvidenceEdgeRelation::Supports,
                capsule_digest: Some(source_digest),
                identity_digest: Some(ContentDigest::sha256(sensor.as_str().as_bytes())),
            });
        }
        let mut outbox = DurableNotificationOutbox::open(
            &fixture.root,
            &fixture.manifest.site_id,
            Arc::new(fss_object::HostSpoolIo),
        )?;
        for ordinal in 0..count {
            let id = EventId::parse(format!("event:batch-{ordinal}"))?;
            let event = EventHypothesis {
                schema: EventHypothesis::SCHEMA.to_owned(),
                event_id: id.clone(),
                revision: 1,
                supersedes: None,
                state: EventState::Corroborated,
                kind: EventKind::UnknownPresence,
                interval: CaptureInterval::new(TimestampNs(10), TimestampNs(11))?,
                uncertainty_reason: None,
                zone_ids: vec!["yard".to_owned()],
                track_ids: Vec::new(),
                probability: ProbabilityInterval::new(0.0, 1.0)?,
                decision_path: policy_decision_path(
                    &id,
                    &evidence,
                    EventState::Corroborated,
                    ReferencePolicyAction::PrepareAlert,
                ),
                evidence: evidence.clone(),
                model_receipts: Vec::new(),
            };
            let receipt = storage.commit_event_hypothesis(
                &event,
                fixture.sensors()?,
                regions.storage_ledger_cx(),
                regions.region_tree(),
            )?;
            outbox.observe(NotificationCandidate {
                event_id: id.clone(),
                event_revision: event.revision,
                event_digest: event.revision_digest(),
                decision_fingerprint: event.decision_path.fingerprint,
                state: event.state,
                prepare_alert: true,
                commit_sequence: receipt.commit_sequence,
                history_root: receipt.history_root,
                state_root: receipt.authority_root,
            })?;
            fixture.events.push(id);
        }
        drop(outbox);
        storage.shutdown_and_flush()?;
        Ok(fixture)
    }

    fn regions(&self) -> TestResult<DaemonRegionTree> {
        Ok(DaemonRegionTree::initialize(
            &self.manifest,
            "principal:outbox-cli-fixture",
            TimestampNs(0),
        )?)
    }

    fn sensors(&self) -> TestResult<Vec<SensorId>> {
        Ok(vec![
            SensorId::parse("sensor:batch-a")?,
            SensorId::parse("sensor:batch-b")?,
        ])
    }

    fn route(&self) -> TestResult<NativeWebhookRoute> {
        Ok(NativeWebhookRoute::new(
            "outbox-test-relay",
            "https://127.0.0.1:9/never-sent",
            SecretId::parse("secret:outbox-cli:absent")?,
            ContentDigest::sha256(b"no-network-test-SPKI"),
            Duration::from_secs(1),
        )?)
    }

    fn request(&self, maximum: usize) -> TestResult<OutboxOptions> {
        Ok(OutboxOptions {
            route: self.route()?,
            maximum,
            after_event_id: None,
            expected_head: None,
        })
    }

    fn preview(&self, maximum: usize) -> TestResult<OutboxOutcome> {
        let outcome = self.run(&Command::OutboxPreview(self.request(maximum)?))?;
        assert_eq!(
            outcome.plan.eligible_count(),
            maximum.min(self.events.len())
        );
        assert!(outcome.refusal.is_none());
        Ok(outcome)
    }

    fn run(&self, command: &Command) -> TestResult<OutboxOutcome> {
        let (outcome, cleanup) = execute(command, &self.manifest, &self.root)?;
        assert!(
            cleanup.is_none(),
            "storage or region cleanup refused: {cleanup:?}"
        );
        match outcome {
            Outcome::Outbox(outcome) => Ok(outcome),
            _ => Err("outbox execution returned another command's outcome".into()),
        }
    }

    fn command(
        &self,
        plan: &NativeNotificationBatchPlan,
        approval: ContentDigest,
        credentials: Option<(&Path, &Path)>,
    ) -> TestResult<Command> {
        let mut request = self.request(plan.selection().maximum())?;
        request.expected_head = Some(plan.selection().head());
        request.after_event_id = plan.selection().after_event_id().cloned();
        let (vault_dir, passphrase_file) = credentials.map_or_else(
            || {
                (
                    self.root.join("vault-must-not-open"),
                    self.root.join("passphrase-must-not-read"),
                )
            },
            |(vault, passphrase)| (vault.to_path_buf(), passphrase.to_path_buf()),
        );
        Ok(Command::OutboxDispatch {
            request,
            approval,
            vault_dir,
            passphrase_file,
        })
    }

    fn journal_bytes(&self) -> TestResult<Vec<u8>> {
        Ok(fs::read(self.root.join(NATIVE_NOTIFICATION_JOURNAL))?)
    }

    fn prepare(&self, plan: &NativeNotificationPlan) -> TestResult {
        let payload = NotifyPayload {
            operation_id: plan.operation_id().clone(),
            idempotency_key: plan.idempotency_key().clone(),
            event_root: plan.authority().event_digest(),
            event_revision_digest: plan.authority().event_digest(),
            channel: plan.route().target().target_id.clone(),
            event_metadata: None,
            visual_attachment: None,
        };
        let mut journal = DurableEffectJournal::open_existing_exclusive_bounded(
            self.root.join(NATIVE_NOTIFICATION_JOURNAL),
            MAX_NATIVE_NOTIFICATION_JOURNAL_BYTES,
        )?;
        journal.prepare_with_authority(
            EffectIntent::new(
                plan.operation_id().clone(),
                plan.idempotency_key().clone(),
                NATIVE_NOTIFICATION_EFFECT_CLASS,
                compute_notification_request_digest(&payload, plan.route().route_digest()),
                plan.authority().proof_digest(),
            )?,
            plan.obligation_id().clone(),
            "native notification independently reconciled; HTTPS acceptance is not verified delivery",
            EffectAuthority::new(context::PRINCIPAL, RuntimeGrant::AlertCommit.as_str(), None)?,
            context::now()?,
        )?;
        Ok(())
    }

    fn empty_vault(&self) -> TestResult<(PathBuf, PathBuf)> {
        let vault_dir = self.root.join("empty-signing-vault");
        let passphrase_file = self.root.join("fixture-passphrase");
        let mut vault = LocalEncryptedVault::open_with_entropy(
            &vault_dir,
            KdfParams::for_testing(1)?,
            LabEntropy::from_seed([0x71; 32]),
        );
        let passphrase = SecretBytes::from_slice(b"synthetic-outbox-test-passphrase")?;
        vault.initialize(&passphrase)?;
        vault.lock();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&passphrase_file)?;
        file.write_all(passphrase.as_slice())?;
        file.sync_all()?;
        Ok((vault_dir, passphrase_file))
    }

    fn advance_canonical_head(&self) -> TestResult {
        let regions = self.regions()?;
        let mut storage =
            StorageEngine::open_for_native_notification(&self.manifest, Some(&self.root))?;
        storage.commit_coverage_and_liveness(
            &self.sensors()?[0],
            "yard",
            CoverageStatus::Covered,
            SensorLivenessStatus::Online,
            0,
            TimestampNs(20),
            TimestampNs(21),
            regions.storage_ledger_cx(),
            regions.region_tree(),
        )?;
        storage.shutdown_and_flush()?;
        Ok(())
    }

    fn fail_first_before_network(&self, plan: &NativeNotificationPlan) -> TestResult {
        let now = context::now()?;
        let scope = OperatorScope::for_events(
            self.manifest.digest(),
            &self.events,
            Some(plan.route().scope_resource()),
            None,
            now,
        )?;
        let storage =
            StorageEngine::open_for_native_notification(&self.manifest, Some(&self.root))?;
        let mut delivery =
            NativeNotificationDelivery::open(&self.root, &scope.authority, &scope.tree)?;
        let vault = LocalEncryptedVault::open(self.root.join("intentionally-locked-vault"));
        let secret_cx = context::secret_context(
            plan.operation_id(),
            plan.route().target().secret_scope.clone(),
            now,
        )?;
        let report = delivery.dispatch(
            &storage,
            plan,
            plan.approval_digest(),
            NativeNotificationDispatchCx {
                authority: &scope.authority,
                regions: &scope.tree,
                vault: &vault,
                secret_cx: &secret_cx,
                now,
                entropy: &mut OsEntropy::new(),
            },
        )?;
        assert_eq!(report.status.operation.state, EffectState::Failed);
        assert_eq!(report.transport_error, Some(ERR_NOTIFY_VAULT_001));
        drop(delivery);
        storage.shutdown_and_flush()?;
        scope.finish(context::now()?)?;
        Ok(())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn wrong_approval_and_changed_canonical_head_refuse_before_credentials() -> TestResult {
    let fixture = Fixture::new(1)?;
    let preview = fixture.preview(1)?;
    let before = fixture.journal_bytes()?;
    let command = fixture.command(
        &preview.plan,
        ContentDigest::sha256(b"wrong batch approval"),
        None,
    )?;
    let refused = fixture.run(&command)?;
    assert_eq!(
        refused
            .refusal
            .as_ref()
            .map(|refusal| refusal.error_id.as_str()),
        Some(fss_daemon::notification_delivery::ERR_NATIVE_NOTIFICATION_APPROVAL_001)
    );
    assert!(!refused.command_succeeded());
    assert!(matches!(
        refused.entries.as_slice(),
        [EntryProgress::Ready(None)]
    ));
    assert_eq!(fixture.journal_bytes()?, before);

    fixture.advance_canonical_head()?;
    let stale = fixture.command(&preview.plan, preview.plan.approval_digest(), None)?;
    let refused = fixture.run(&stale)?;
    assert_eq!(
        refused
            .refusal
            .as_ref()
            .map(|refusal| refusal.error_id.as_str()),
        Some(fss_daemon::notification_delivery::ERR_NATIVE_NOTIFICATION_APPROVAL_001)
    );
    assert_ne!(
        refused.plan.approval_digest(),
        preview.plan.approval_digest()
    );
    assert_eq!(fixture.journal_bytes()?, before);
    assert!(!fixture.root.join("vault-must-not-open").exists());
    assert!(!fixture.root.join("passphrase-must-not-read").exists());
    Ok(())
}

#[test]
fn interrupted_page_resumes_only_untouched_members_and_completed_retry_never_opens_vault()
-> TestResult {
    let fixture = Fixture::new(3)?;
    let preview = fixture.preview(3)?;
    let first = preview.plan.entries()[0]
        .plan()
        .ok_or("first eligible plan missing")?;
    fixture.fail_first_before_network(first)?;
    let after_first = fixture.journal_bytes()?;
    let reopened = fixture.preview(3)?;
    assert_eq!(
        reopened.plan.approval_digest(),
        preview.plan.approval_digest()
    );
    assert!(
        matches!(&reopened.entries[0], EntryProgress::AlreadyAttempted(status)
        if status.operation.state == EffectState::Failed)
    );
    let (vault, passphrase) = fixture.empty_vault()?;
    let command = fixture.command(
        &preview.plan,
        preview.plan.approval_digest(),
        Some((&vault, &passphrase)),
    )?;
    let resumed = fixture.run(&command)?;
    fss_core::json_input::parse(&resumed.to_json())?;
    assert!(resumed.refusal.is_none());
    assert!(
        matches!(&resumed.entries[0], EntryProgress::AlreadyAttempted(status)
        if status.operation.state == EffectState::Failed)
    );
    for progress in &resumed.entries[1..] {
        assert!(matches!(progress, EntryProgress::Dispatched(report)
            if report.status.operation.state == EffectState::Failed
                && report.transport_error == Some(ERR_NOTIFY_VAULT_001)));
    }
    assert!(!resumed.command_succeeded());
    let completed = fixture.journal_bytes()?;
    assert!(completed.len() > after_first.len());
    assert_eq!(&completed[..after_first.len()], after_first.as_slice());

    // Credential paths do not exist: any attempt to unlock would turn this into a batch error.
    let repeated =
        fixture.run(&fixture.command(&preview.plan, preview.plan.approval_digest(), None)?)?;
    fss_core::json_input::parse(&repeated.to_json())?;
    assert!(repeated.refusal.is_none());
    assert!(repeated.entries.iter().all(
        |progress| matches!(progress, EntryProgress::AlreadyAttempted(status)
        if status.operation.state == EffectState::Failed)
    ));
    assert_eq!(
        repeated.plan.approval_digest(),
        preview.plan.approval_digest()
    );
    assert_eq!(fixture.journal_bytes()?, completed);
    assert!(!repeated.to_json().contains("\"verified_delivery\":true"));
    assert!(
        !repeated
            .to_json()
            .contains("\"operator_acknowledged\":true")
    );
    Ok(())
}

#[test]
fn stale_prepared_member_is_retained_while_later_unprepared_member_proceeds() -> TestResult {
    let fixture = Fixture::new(2)?;
    let original = fixture.preview(2)?;
    let first = original.plan.entries()[0]
        .plan()
        .ok_or("first eligible plan missing")?;
    // Seed a real immutable preparation from the public plan coordinates, before any send.
    // The later canonical publication changes only its precondition proof, not duplicate ID.
    fixture.prepare(first)?;
    fixture.advance_canonical_head()?;
    let current = fixture.preview(2)?;
    assert_ne!(
        current.plan.approval_digest(),
        original.plan.approval_digest()
    );
    assert_eq!(
        current.plan.entries()[0]
            .plan()
            .map(NativeNotificationPlan::operation_id),
        Some(first.operation_id())
    );
    assert!(
        matches!(&current.entries[0], EntryProgress::Refused { retained: Some(status), status_refusal: None, .. }
        if status.operation.state == EffectState::Prepared)
    );
    assert!(matches!(&current.entries[1], EntryProgress::Ready(None)));
    let (vault, passphrase) = fixture.empty_vault()?;
    let result = fixture.run(&fixture.command(
        &current.plan,
        current.plan.approval_digest(),
        Some((&vault, &passphrase)),
    )?)?;
    assert!(result.refusal.is_none());
    assert!(
        matches!(&result.entries[0], EntryProgress::Refused { retained: Some(status), .. }
        if status.operation.state == EffectState::Prepared)
    );
    assert!(
        matches!(&result.entries[1], EntryProgress::Dispatched(report)
        if report.status.operation.state == EffectState::Failed
            && report.transport_error == Some(ERR_NOTIFY_VAULT_001))
    );
    assert!(!result.command_succeeded());
    Ok(())
}

#[test]
fn canonical_cancellation_refuses_before_vault_and_preserves_other_selected_work() -> TestResult {
    let fixture = Fixture::new(2)?;
    let original = fixture.preview(2)?;
    let first = original.plan.entries()[0]
        .plan()
        .ok_or("first eligible plan missing")?;
    fixture.prepare(first)?;
    let now = context::now()?;
    let scope = OperatorScope::for_cancellation(
        fixture.manifest.digest(),
        first.operation_id(),
        fss_ipc::deployment_root_digest(&fixture.root),
        true,
        now,
    )?;
    let mut storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let mut delivery =
        NativeNotificationDelivery::open(&fixture.root, &scope.authority, &scope.tree)?;
    let cancellation = delivery.preview_cancellation(&storage, first.operation_id(), now)?;
    let cancelled = delivery.cancel(
        &mut storage,
        &cancellation,
        cancellation.approval_digest(),
        now,
    )?;
    assert_eq!(cancelled.status.operation.state, EffectState::Cancelled);
    assert_eq!(cancelled.status.cancellation, Some(cancellation.clone()));
    drop(delivery);
    storage.shutdown_and_flush()?;
    scope.finish(context::now()?)?;

    // A completed cancellation is an unsent refusal, never an already-attempted send.
    let terminal = fixture.preview(1)?;
    let terminal =
        fixture.run(&fixture.command(&terminal.plan, terminal.plan.approval_digest(), None)?)?;
    assert!(terminal.refusal.is_none());
    assert!(matches!(&terminal.entries[0], EntryProgress::Refused {
        retained: Some(status), status_refusal: None, ..
    } if status.operation.state == EffectState::Cancelled
        && status.cancellation.as_ref() == Some(&cancellation)));

    // Model a crash after canonical publication and location binding but before the final
    // cancellation append. Only this fixture's exact last frame is removed; the same journal
    // inode, immutable preparation, custody binding and canonical request remain retained.
    let completed = fss_ledger::recover_bytes(&fixture.journal_bytes()?)?;
    let last = completed
        .records()
        .last()
        .ok_or("cancellation frame missing")?;
    assert!(matches!(
        EffectJournalTransition::from_canonical_bytes(last.payload())?,
        EffectJournalTransition::Cancel { operation_id, .. }
            if &operation_id == first.operation_id()
    ));
    let file = OpenOptions::new()
        .write(true)
        .open(fixture.root.join(NATIVE_NOTIFICATION_JOURNAL))?;
    file.set_len(completed.committed_len() - last.framed_len())?;
    file.sync_all()?;
    drop(file);
    let pending_bytes = fixture.journal_bytes()?;

    let pending = fixture.preview(1)?;
    assert!(matches!(&pending.entries[0], EntryProgress::Refused {
        refusal, retained: Some(status), status_refusal: None,
    } if refusal.detail.contains("canonical cancellation request")
        && status.operation.state == EffectState::Prepared
        && status.canonical_status_checked
        && status.cancellation.as_ref() == Some(&cancellation)));
    let pending =
        fixture.run(&fixture.command(&pending.plan, pending.plan.approval_digest(), None)?)?;
    assert!(pending.refusal.is_none());
    assert!(!pending.command_succeeded());
    assert!(matches!(&pending.entries[0], EntryProgress::Refused {
        refusal, retained: Some(status), status_refusal: None,
    } if refusal.detail.contains("canonical cancellation request")
        && status.operation.state == EffectState::Prepared
        && status.cancellation.as_ref() == Some(&cancellation)));
    assert_eq!(fixture.journal_bytes()?, pending_bytes);
    assert!(!fixture.root.join("vault-must-not-open").exists());
    assert!(!fixture.root.join("passphrase-must-not-read").exists());
    fss_core::json_input::parse(&pending.to_json())?;

    let current = fixture.preview(2)?;
    assert!(matches!(&current.entries[1], EntryProgress::Ready(None)));
    let (vault, passphrase) = fixture.empty_vault()?;
    let result = fixture.run(&fixture.command(
        &current.plan,
        current.plan.approval_digest(),
        Some((&vault, &passphrase)),
    )?)?;
    assert!(result.refusal.is_none());
    assert!(matches!(&result.entries[0], EntryProgress::Refused {
        retained: Some(status), ..
    } if status.operation.state == EffectState::Prepared
        && status.cancellation.as_ref() == Some(&cancellation)));
    assert!(
        matches!(&result.entries[1], EntryProgress::Dispatched(report)
        if report.status.operation.state == EffectState::Failed
            && report.transport_error == Some(ERR_NOTIFY_VAULT_001))
    );
    Ok(())
}

#[test]
fn expired_batch_preserves_unattempted_members_before_credential_access() -> TestResult {
    let fixture = Fixture::new(1)?;
    let preview = fixture.preview(1)?;
    let command = fixture.command(&preview.plan, preview.plan.approval_digest(), None)?;
    let mut clock = BatchClock::new(command.outbox().ok_or("outbox options missing")?)?;
    clock.window = Duration::ZERO;
    let scope = OperatorScope::for_events(
        fixture.manifest.digest(),
        &fixture.events,
        Some(preview.plan.route().scope_resource()),
        None,
        clock.started,
    )?;
    let storage =
        StorageEngine::open_for_native_notification(&fixture.manifest, Some(&fixture.root))?;
    let mut delivery =
        NativeNotificationDelivery::open(&fixture.root, &scope.authority, &scope.tree)?;
    let before = fixture.journal_bytes()?;
    let mut outcome = OutboxOutcome::new(preview.plan, true);
    execute_owned(
        &command,
        &storage,
        &mut delivery,
        &scope,
        &clock,
        &mut outcome,
    );
    assert!(
        outcome
            .refusal
            .as_ref()
            .is_some_and(|refusal| refusal.detail.contains("deadline expired"))
    );
    assert!(matches!(
        outcome.entries.as_slice(),
        [EntryProgress::Ready(None)]
    ));
    assert_eq!(fixture.journal_bytes()?, before);
    drop(delivery);
    storage.shutdown_and_flush()?;
    scope.finish(context::now()?)?;
    Ok(())
}
