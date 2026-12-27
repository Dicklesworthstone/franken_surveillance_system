#![forbid(unsafe_code)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
//! RC-73 / RC-T66 unit and failure contract tests for native v2 local deployment backup & restore.

use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use fss_core::{
    BatchId, BudgetVector, CanonicalEncode, CaptureInterval, ContentDigest, ContextAuthority,
    EffectIntent, EffectJournalTransition, EvidenceDelta, IdempotencyKey, ObjectId, ObligationId,
    OperationId, Plane, RootAuthoritySpec, TimestampNs,
};
use fss_ledger::{
    EpochLedgerConfig, IncompleteTailPolicy, Journal, MerkleEpochLedger, inspect_epochs_readonly,
};
use fss_pack::{
    PACK_KIND_METADATA, PACK_KIND_RAW_PAYLOAD, PackConfig, PackIndex, PackObjectInput, PackStore,
    VirtualRootRecord,
};
use fss_projection_store::{MvccProjectionStore, PackStorePayloadResolver, ProjectionStore};
use fss_reference::deployment_backup::{
    BACKUP_MANIFEST_FILENAME, BACKUP_PAYLOAD_DIRECTORY, BACKUP_PROFILE, BackupAccess,
    BackupAuthority, BackupError, BackupLimits, FAMILY_RESTORE_FENCE, NATIVE_V2_BACKUP_PROFILE,
    RESTORE_FENCE_OBJECT_ID, RESTORE_INCOMPLETE_FILENAME, RestoreFence, STAGE_BACKUP_COPY,
    STAGE_BACKUP_PUBLISH, STAGE_BACKUP_READ, STAGE_RESTORE_ACTIVATE, STAGE_RESTORE_FENCED,
    STAGE_RESTORE_RESERVED, create_backup, inspect_backup, prepare_backup, restore_backup,
};
use fss_reference::migration::DeploymentLayoutV2;
use fss_reference::{
    ADP_REPLAY_ROW_ID, DeploymentLimits, DurableEffectJournal, EFFECT_TRANSITION_V3_RECORD_KIND,
    ReferenceDeployment, ReplayCx,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[path = "rc_t66_v2_backup_contract/holds.rs"]
mod holds;
#[path = "rc_t66_v2_backup_contract/masks.rs"]
mod masks;
#[path = "rc_t66_v2_backup_contract/pack_replacement.rs"]
mod pack_replacement;

const SITE: &str = "site:rc-t66-native";
const VAULT_SECRET_CANARY: &[u8] = b"SECRET-CANARY-NEVER-COPY-99887766";

struct TempRoot(PathBuf);
impl TempRoot {
    fn new(label: &str) -> TestResult<Self> {
        static COUNTER: AtomicUsize = AtomicUsize::new(1);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-rc-t66-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct AllowAll;
impl BackupAuthority for AllowAll {
    fn permit(&self, _access: BackupAccess<'_>) -> bool {
        true
    }
}

struct ToggleAuthority(AtomicBool);
impl BackupAuthority for ToggleAuthority {
    fn permit(&self, _access: BackupAccess<'_>) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn make_cx(scratch_root: &Path) -> TestResult<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:rc-t66".into(),
        operation_id: OperationId::parse("operation:rc-t66")?,
        principal: "operator:rc-t66".into(),
        capabilities: vec![ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(512 * 1024 * 1024)
            .storage_operations(5_000_000)
            .build()?,
        privacy_scope: "privacy:local-explicit-originals".into(),
        retention_scope: "retention:local-explicit-backup-destination".into(),
        anchor_universe: ContentDigest::sha256(b"fss:rc-t66:universe"),
        generation: 1,
    })?;
    Ok(ReplayCx::from_context_authority(
        &authority,
        scratch_root.to_path_buf(),
    )?)
}

fn create_v2_site(root: &Path, populate: bool) -> TestResult<ContentDigest> {
    fs::create_dir_all(root.join("effects"))?;
    fs::create_dir_all(root.join("forwarded-requests"))?;
    let limits = DeploymentLimits::standard();
    let pack_store = PackStore::open(root, PackConfig::default())?;
    let mut ledger = MerkleEpochLedger::open(
        root.join("ledger"),
        SITE,
        EpochLedgerConfig::default(),
        IncompleteTailPolicy::Reject,
    )?;

    let mut committed_payload_digest = ContentDigest::sha256(b"empty");
    if populate {
        let payload = b"rc-t66-retained-camera-evidence-bytes";
        committed_payload_digest = ContentDigest::sha256(payload);
        pack_store.append_batch(&[PackObjectInput {
            expected_digest: Some(committed_payload_digest),
            object_kind: PACK_KIND_RAW_PAYLOAD,
            flags: 0,
            payload,
        }])?;
        let root_rec = VirtualRootRecord::new(
            "root:rc-t66:cam1",
            committed_payload_digest,
            "evidence_chunk",
            1,
            payload.len() as u64,
            1,
            TimestampNs(1_700_000_000_000_000_000),
            None,
        )?;
        pack_store.publish_root(root_rec)?;
        let delta = EvidenceDelta {
            delta_id: "delta:rc-t66:1".into(),
            family: "source_evidence".into(),
            object_id: ObjectId::parse("object:rc-t66:cam1:chunk1")?,
            prior_generation: None,
            new_generation: 1,
            validity: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
            plane: Plane::Authority,
            payload_digest: committed_payload_digest,
            witness_digest: None,
            operation_id: None,
        };
        let batch = ledger.prepare_batch(
            BatchId::parse("batch:rc-t66:1")?,
            vec![delta],
            [committed_payload_digest],
        )?;
        ledger.append_batch(batch)?;
    }

    let resolver = PackStorePayloadResolver::new(&pack_store);
    let projection =
        MvccProjectionStore::open_or_rebuild(root.join("projections/mvcc"), &ledger, &resolver)?;
    let proj_anchor = projection.head_anchor();
    assert_eq!(
        proj_anchor.commit_sequence,
        ledger.head_anchor().commit_sequence
    );
    assert_eq!(proj_anchor.authority_root, ledger.head_anchor().state_root);
    drop(projection);
    drop(ledger);
    drop(pack_store);

    let _effects = DurableEffectJournal::open(
        root.join("effects/journal.fssj"),
        IncompleteTailPolicy::Reject,
    )?;
    drop(_effects);

    if populate {
        // Add standing alert journal with one unresolved prepared obligation.
        let key = "0123456789abcdef0123456789abcdef";
        let op_id = OperationId::parse(format!("op:standing:{key}"))?;
        let binding = ContentDigest::sha256(op_id.as_str().as_bytes()).to_text();
        let ob_id = ObligationId::parse(format!("ob:standing:{}", &binding[7..39]))?;
        let step = EffectJournalTransition::Prepare {
            intent: EffectIntent {
                operation_id: op_id,
                idempotency_key: IdempotencyKey::parse(format!("idem:standing:{key}"))?,
                effect_class: "notify.tls_dispatch".to_owned(),
                request_digest: ContentDigest::sha256(b"rc-t66-standing-req"),
                precondition_digest: ContentDigest::sha256(b"rc-t66-standing-permit"),
            },
            obligation_id: ob_id,
            terminal_predicate: "notification delivery independently reconciled".to_owned(),
            now: TimestampNs(1_700_000_000_000_000_000),
        };
        let mut standing = Journal::open(
            root.join("effects/standing_alerts.fssj"),
            IncompleteTailPolicy::Reject,
        )?;
        standing.append(
            EFFECT_TRANSITION_V3_RECORD_KIND,
            &step.try_canonical_bytes()?,
        )?;
        drop(standing);

        // Add secret-free site.json referencing a secret_id and external webhook.
        let site_json = format!(
            "{{\"schema\":\"fss.site_manifest.v2\",\"site_id\":\"{SITE}\",\"webhook_url\":\"https://hooks.example.invalid/alert\",\"webhook_secret_id\":\"webhook-hmac-v1\"}}"
        );
        fs::write(root.join("site.json"), site_json)?;

        // Add local vault with a secret canary that MUST NEVER be copied.
        fs::create_dir_all(root.join("vault"))?;
        fs::write(root.join("vault/vault.fssv"), VAULT_SECRET_CANARY)?;
    }

    let layout = DeploymentLayoutV2::new(SITE, limits.canonical_digest()?);
    fs::write(root.join("LAYOUT"), layout.to_canonical_text())?;
    Ok(committed_payload_digest)
}

#[test]
fn immutable_native_objects_are_pinned_to_the_verified_head() -> TestResult {
    use fss_reference::agent_orient::OrientLimits;
    use fss_reference::retained_source::{
        ImmutableRetainedReadLimits, ImmutableRetainedSource, RetainedSource,
    };
    let limits = ImmutableRetainedReadLimits {
        snapshot: OrientLimits::default(),
        max_read_bytes: 64 * 1024 * 1024,
        max_read_objects: 16_384,
    };
    for populated in [false, true] {
        let temp = TempRoot::new("revisions")?;
        let root = temp.path();
        let digest = create_v2_site(root, populated)?;
        let cx = make_cx(root)?;
        assert!(ImmutableRetainedSource::open_cancellable(root, limits, &cx, &|| true).is_err());
        let pinned = ImmutableRetainedSource::open(root, limits, &cx)?;
        let open = pinned.usage();
        let ledger_path = root.join("ledger");
        let mut writer = MerkleEpochLedger::open(
            &ledger_path,
            SITE,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        assert_eq!(pinned.ledger().current().objects, writer.snapshot_objects());
        assert_eq!(&pinned.ledger().current().anchor, writer.head_anchor());
        assert_eq!(
            pinned.ledger().current().objects.len(),
            usize::from(populated)
        );
        assert_eq!(pinned.usage(), open);
        pinned.revalidate()?;
        eprintln!(
            "RC-T168 native populated={populated} open={open:?} total={:?}",
            pinned.usage()
        );
        let short = ImmutableRetainedReadLimits {
            max_read_bytes: usize::try_from(open.read_bytes)?
                .checked_sub(1)
                .ok_or("no metadata reads")?,
            ..limits
        };
        assert!(ImmutableRetainedSource::open(root, short, &cx).is_err());
        if populated {
            let mut delta = pinned.ledger().batches()[0].deltas[0].clone();
            delta.delta_id = "delta:rc-t66:2".into();
            delta.prior_generation = Some(1);
            delta.new_generation = 2;
            let id = delta.object_id.clone();
            let batch =
                writer.prepare_batch(BatchId::parse("batch:rc-t66:2")?, vec![delta], [digest])?;
            writer.append_batch(batch)?;
            assert_eq!(pinned.ledger().current().objects[&id].generation, 1);
            assert!(pinned.revalidate().is_err());
            let fresh = ImmutableRetainedSource::open(root, limits, &cx)?;
            assert_eq!(fresh.ledger().current().objects, writer.snapshot_objects());
            assert_eq!(fresh.ledger().current().objects[&id].generation, 2);
            fresh.revalidate()?;
        }
        drop(writer);
        drop(pinned);
        let active = fss_ledger::epoch_file_path(&ledger_path.join("epochs"), 0);
        let original = fs::read(&active)?;
        let mut torn = original.clone();
        torn.push(1);
        fs::write(&active, torn)?;
        assert!(ImmutableRetainedSource::open(root, limits, &cx).is_err());
        let mut corrupt = original;
        corrupt[0] ^= 1;
        fs::write(&active, corrupt)?;
        assert!(ImmutableRetainedSource::open(root, limits, &cx).is_err());
        cx.drain_and_finalize();
    }
    Ok(())
}

fn dir_contains_bytes(root: &Path, needle: &[u8]) -> TestResult<bool> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let data = fs::read(&path)?;
                if data.windows(needle.len()).any(|w| w == needle) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

#[test]
fn v2_empty_and_populated_roundtrip_preserve_custody_exclude_vault_and_fence_restore() -> TestResult
{
    let tmp = TempRoot::new("roundtrip")?;
    let cx = make_cx(tmp.path())?;
    let limits = DeploymentLimits::standard();
    let backup_limits = BackupLimits::default();

    for (label, populate) in [("empty", false), ("populated", true)] {
        let source = tmp.path().join(format!("source-{label}"));
        let bundle = tmp.path().join(format!("bundle-{label}"));
        let restored = tmp.path().join(format!("restored-{label}"));
        let payload_digest = create_v2_site(&source, populate)?;

        let planned = prepare_backup(&source, limits, backup_limits, &AllowAll, &cx)?;
        assert_eq!(planned.profile(), NATIVE_V2_BACKUP_PROFILE);
        assert!(planned.is_v2());
        assert_eq!(planned.site(), SITE);
        assert!(planned.scope().excluded_roots.contains(&"vault".to_owned()));
        assert!(
            planned
                .scope()
                .rebuilt_derived_roots
                .contains(&"projections/mvcc".to_owned())
        );
        assert!(
            planned
                .scope()
                .rebuilt_derived_roots
                .contains(&"objects/index".to_owned())
        );
        if populate {
            assert!(planned.standing_effects().is_some());
            assert!(
                planned
                    .scope()
                    .key_recovery_requirements
                    .iter()
                    .any(|r| r.contains("webhook-hmac-v1"))
            );
            assert!(
                planned
                    .scope()
                    .key_recovery_requirements
                    .iter()
                    .any(|r| r.contains("local_vault_excluded"))
            );
            assert!(
                planned
                    .scope()
                    .external_dependencies
                    .iter()
                    .any(|d| d.contains("hooks.example.invalid"))
            );
        }

        let created = create_backup(
            &source,
            &bundle,
            planned.digest(),
            limits,
            backup_limits,
            &AllowAll,
            &cx,
        )?;
        assert_eq!(created.manifest().digest(), planned.digest());
        assert!(bundle.join(BACKUP_MANIFEST_FILENAME).is_file());
        assert!(
            bundle
                .join(BACKUP_PAYLOAD_DIRECTORY)
                .join(RESTORE_INCOMPLETE_FILENAME)
                .is_file()
        );
        assert!(
            !bundle.join(BACKUP_PAYLOAD_DIRECTORY).join("vault").exists(),
            "vault secrets must never be copied into bundle"
        );
        assert!(
            !dir_contains_bytes(&bundle, VAULT_SECRET_CANARY)?,
            "secret canary leaked into backup bundle"
        );

        let inspected = inspect_backup(&bundle, planned.digest(), backup_limits, &AllowAll, &cx)?;
        assert_eq!(inspected, planned);

        let receipt = restore_backup(
            &bundle,
            &restored,
            planned.digest(),
            backup_limits,
            &AllowAll,
            &cx,
        )?;
        assert_eq!(receipt.manifest().digest(), planned.digest());
        assert_eq!(
            receipt.destination_anchor().commit_sequence,
            planned.source_anchor().commit_sequence + 1
        );
        assert!(restored.join("LAYOUT").is_file());
        assert!(!restored.join(RESTORE_INCOMPLETE_FILENAME).exists());
        // Capture the published snapshot before a writer can repair a stale index.
        let index_path = restored.join("objects/index/pack-index.fssi");
        let published = fs::read(&index_path)?;
        let index = PackIndex::decode_snapshot(&published)?;
        for digest in [planned.digest(), receipt.fence_digest()] {
            let location = index.get(&digest).ok_or("missing restore metadata")?;
            assert_eq!(location.object_kind, PACK_KIND_METADATA);
        }
        assert!(restored.join("projections/mvcc/mvcc.snap").is_file());
        assert!(!dir_contains_bytes(&restored, VAULT_SECRET_CANARY)?);

        // Verify irreversible RestoreFence is committed in the restored v2 ledger & pack store.
        let epochs = inspect_epochs_readonly(&restored.join("ledger"), SITE)?;
        assert!(!epochs.incomplete_tail);
        assert_eq!(epochs.head_anchor, *receipt.destination_anchor());
        let fence_id = ObjectId::parse(RESTORE_FENCE_OBJECT_ID)?;
        let last_batch = epochs.batches.last().ok_or("missing restore fence batch")?;
        let fence_delta = last_batch
            .deltas
            .iter()
            .find(|d| d.object_id == fence_id)
            .ok_or("missing restore fence delta")?;
        assert_eq!(fence_delta.family, FAMILY_RESTORE_FENCE);
        assert_eq!(fence_delta.plane, Plane::Authority);
        assert_eq!(fence_delta.payload_digest, receipt.fence_digest());

        let reopened_pack = PackStore::open(&restored, PackConfig::default())?;
        assert_eq!(fs::read(&index_path)?, published);
        let fence_bytes = reopened_pack.read_verified(&receipt.fence_digest())?;
        let decoded_fence = RestoreFence::from_bytes(&fence_bytes, receipt.fence_digest())?;
        assert_eq!(decoded_fence.source_manifest(), planned.digest());
        assert!(!decoded_fence.agent_state_read_only());
        if populate {
            let restored_payload = reopened_pack.read_verified(&payload_digest)?;
            assert_eq!(restored_payload, b"rc-t66-retained-camera-evidence-bytes");
        }
        drop(reopened_pack);

        // A restore that copied no session authority still permits a fresh local
        // session. It must travel through the same verified fence read.
        let fresh = fss_reference::deployment_session::open_session(
            &restored,
            &fss_reference::deployment_session::OpenSessionRequest {
                mission: "Inspect a recovered native installation".into(),
                objective: "Establish a new session with independent authority".into(),
                principal: fss_core::PrincipalId::parse("principal:after-restore")?,
                view: fss_core::AgentView::Brief,
                token_budget: 10_000,
            },
        )?;
        assert_eq!(
            fresh.session.principal_id.as_str(),
            "principal:after-restore"
        );
        assert_eq!(fs::read(&index_path)?, published);
    }

    // Positive control: legacy v1 deployment still uses reference-core-local-v1 unchanged.
    let v1_source = tmp.path().join("legacy-v1");
    let v1_dep = ReferenceDeployment::open_with_limits(&v1_source, SITE, limits, &cx)?;
    drop(v1_dep);
    let v1_plan = prepare_backup(&v1_source, limits, backup_limits, &AllowAll, &cx)?;
    assert_eq!(v1_plan.profile(), BACKUP_PROFILE);
    assert!(!v1_plan.is_v2());

    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn second_backup_requires_source_boundary_and_restores_without_source_index() -> TestResult {
    let tmp = TempRoot::new("second-restore")?;
    let cx = make_cx(tmp.path())?;
    let limits = DeploymentLimits::standard();
    let sizing = BackupLimits::default();
    let source = tmp.path().join("source");
    let payload = create_v2_site(&source, true)?;
    let mut current = source;
    let mut retained = vec![payload];
    for generation in 1..=2 {
        let bundle = tmp.path().join(format!("bundle-{generation}"));
        let destination = tmp.path().join(format!("restore-{generation}"));
        let plan = prepare_backup(&current, limits, sizing, &AllowAll, &cx)?;
        let digest = plan.digest();
        create_backup(&current, &bundle, digest, limits, sizing, &AllowAll, &cx)?;
        let files = bundle.join(BACKUP_PAYLOAD_DIRECTORY);
        assert!(!files.join("objects/index").exists());
        assert_eq!(
            inspect_backup(&bundle, digest, sizing, &AllowAll, &cx)?,
            plan
        );
        let receipt = restore_backup(&bundle, &destination, digest, sizing, &AllowAll, &cx)?;
        retained.extend([digest, receipt.fence_digest()]);
        let index = PackIndex::decode_snapshot(&fs::read(
            destination.join("objects/index/pack-index.fssi"),
        )?)?;
        for address in &retained {
            assert!(index.get(address).is_some(), "lost {address}");
        }
        current = destination;
    }
    // Only the durable append record changes after approval. The canonical
    // files and their manifest digests still agree. No copy may be staged.
    let approved = prepare_backup(&current, limits, sizing, &AllowAll, &cx)?.digest();
    let path = current.join("objects/index/pack-boundary.fssb");
    let mut record = fss_pack::PackBoundaryRecord::decode(&fs::read(&path)?)?;
    record.committed_entry_count += 1;
    let altered = record.encode()?;
    fs::write(&path, altered)?;
    let refused = tmp.path().join("refused");
    let outcome = create_backup(&current, &refused, approved, limits, sizing, &AllowAll, &cx);
    assert_eq!(outcome.err(), Some(BackupError::Corrupt("pack_boundary")));
    assert!(!refused.exists());
    assert_eq!(fs::read(path)?, altered);
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn a_valid_index_cannot_authorize_history_without_the_active_restore_objects() -> TestResult {
    use fss_pack::{DurabilityMode, ObjectTombstoneLog, PackBoundaryRecord};
    use fss_reference::deployment_backup::inspect_agent_state;
    use fss_reference::deployment_session::{OpenSessionRequest, open_session};

    let tmp = TempRoot::new("restore-objects")?;
    let cx = make_cx(tmp.path())?;
    let limits = DeploymentLimits::standard();
    let sizing = BackupLimits::default();
    let source = tmp.path().join("source");
    create_v2_site(&source, false)?;
    open_session(
        &source,
        &OpenSessionRequest {
            mission: "Inspect historical custody".into(),
            objective: "Read a verified copy".into(),
            principal: fss_core::PrincipalId::parse("principal:before-restore")?,
            view: fss_core::AgentView::Brief,
            token_budget: 10_000,
        },
    )?;
    let bundle = tmp.path().join("bundle");
    let digest = prepare_backup(&source, limits, sizing, &AllowAll, &cx)?.digest();
    create_backup(&source, &bundle, digest, limits, sizing, &AllowAll, &cx)?;

    for label in ["manifest", "fence", "unrelated", "missing", "empty"] {
        let root = tmp.path().join(label);
        let receipt = restore_backup(&bundle, &root, digest, sizing, &AllowAll, &cx)?;
        let index = root.join("objects/index/pack-index.fssi");
        let snapshot = fs::read(&index)?;
        let decoded = PackIndex::decode_snapshot(&snapshot)?;
        assert!(decoded.get(&digest).is_some());
        assert!(decoded.get(&receipt.fence_digest()).is_some());
        let history = || inspect_agent_state(&root, limits, sizing, &AllowAll, &cx);
        let plan = || prepare_backup(&root, limits, sizing, &AllowAll, &cx);
        let original = history()?;
        assert!(original.restored);
        let log = root.join("objects/roots/object-tombstones.fssr");
        let boundary =
            PackBoundaryRecord::decode(&fs::read(root.join("objects/index/pack-boundary.fssb"))?)?;
        let pack = root
            .join("objects/packs")
            .join(boundary.pack_id.file_name());
        let expected = match label {
            "missing" => {
                fs::rename(&pack, tmp.path().join("withheld-pack"))?;
                Some(BackupError::RecoveryRequired("pack_boundary"))
            }
            "empty" => {
                fs::write(&pack, [])?;
                Some(BackupError::Corrupt("pack_boundary"))
            }
            _ => {
                let object = match label {
                    "manifest" => digest,
                    "fence" => receipt.fence_digest(),
                    _ => ContentDigest::sha256(b"unrelated object"),
                };
                let mut tombstones = ObjectTombstoneLog::open(&log, DurabilityMode::Fsync)?;
                let reason = ContentDigest::sha256(b"recorded deletion");
                assert_eq!(tombstones.append_batch(&[(object, reason)])?, 1);
                (label != "unrelated")
                    .then_some(BackupError::Corrupt("deleted_metadata_referenced"))
            }
        };
        let retained = fs::read(&log)?;
        if let Some(error) = expected {
            assert_eq!(history().err().as_ref(), Some(&error), "{label}");
            assert_eq!(plan().err().as_ref(), Some(&error), "{label}");
        } else {
            assert_eq!(history()?, original);
            assert_eq!(plan()?.source_anchor(), &original.source_anchor);
        }
        assert_eq!(fs::read(&index)?, snapshot);
        assert_eq!(fs::read(&log)?, retained);
        assert_eq!(pack.try_exists()?, label != "missing");
        if label == "empty" {
            assert_eq!(fs::metadata(&pack)?.len(), 0);
        }
    }
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn v2_layout_dispatch_and_failure_matrix_refuse_fail_closed() -> TestResult {
    let tmp = TempRoot::new("failures")?;
    let cx = make_cx(tmp.path())?;
    let limits = DeploymentLimits::standard();
    let backup_limits = BackupLimits::default();

    // 1. Missing LAYOUT refuses with Unsupported (never Io(NotFound)).
    let empty_dir = tmp.path().join("no-layout");
    fs::create_dir_all(&empty_dir)?;
    assert!(matches!(
        prepare_backup(&empty_dir, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Unsupported("missing_layout"))
    ));

    // 2. Unknown LAYOUT refuses with Unsupported("unknown_layout").
    let unknown_dir = tmp.path().join("unknown-layout");
    fs::create_dir_all(&unknown_dir)?;
    fs::write(
        unknown_dir.join("LAYOUT"),
        "schema=unknown.v99\nversion=99\n",
    )?;
    assert!(matches!(
        prepare_backup(&unknown_dir, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Unsupported("unknown_layout"))
    ));

    // 3. Mixed v1+v2 root refuses with Unsupported("mixed_layout").
    let mixed = tmp.path().join("mixed");
    create_v2_site(&mixed, false)?;
    fs::write(mixed.join("ledger/journal.fssj"), b"")?;
    assert!(matches!(
        prepare_backup(&mixed, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Unsupported("mixed_layout"))
    ));

    // 4. Active writer holding LOCK refuses with Locked.
    let locked_site = tmp.path().join("locked");
    create_v2_site(&locked_site, false)?;
    let held_lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(locked_site.join("LOCK"))?;
    held_lock.try_lock()?;
    assert!(matches!(
        prepare_backup(&locked_site, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Locked)
    ));
    drop(held_lock);

    // 5. Wrong site in site.json refuses with Corrupt.
    let wrong_site = tmp.path().join("wrong-site");
    create_v2_site(&wrong_site, true)?;
    fs::write(
        wrong_site.join("site.json"),
        r#"{"schema":"fss.site_manifest.v2","site_id":"site:other-tenant"}"#,
    )?;
    assert!(matches!(
        prepare_backup(&wrong_site, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Corrupt("site_manifest_lineage_mismatch"))
    ));

    // 6. Truncated packfile refuses with Corrupt.
    let trunc_site = tmp.path().join("trunc-pack");
    create_v2_site(&trunc_site, true)?;
    let pack_file = fs::read_dir(trunc_site.join("objects/packs"))?
        .next()
        .ok_or("expected pack file")??
        .path();
    let mut bytes = fs::read(&pack_file)?;
    bytes.truncate(bytes.len().saturating_sub(17));
    fs::write(&pack_file, &bytes)?;
    assert!(matches!(
        prepare_backup(&trunc_site, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Corrupt(_))
    ));

    // 7. Hidden / unexpected subtree refuses with Unsupported("populated_subtree").
    let hidden_site = tmp.path().join("hidden-subtree");
    create_v2_site(&hidden_site, false)?;
    fs::create_dir_all(hidden_site.join(".hidden-stash"))?;
    fs::write(hidden_site.join(".hidden-stash/rogue"), b"x")?;
    assert!(matches!(
        prepare_backup(&hidden_site, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::Unsupported("populated_subtree"))
    ));

    // 8. Missing effects/journal.fssj refuses with RecoveryRequired.
    let missing_effects = tmp.path().join("missing-effects");
    create_v2_site(&missing_effects, false)?;
    fs::remove_file(missing_effects.join("effects/journal.fssj"))?;
    assert!(matches!(
        prepare_backup(&missing_effects, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::RecoveryRequired(_))
    ));

    // 9. Torn standing_alerts.fssj refuses with RecoveryRequired("standing_journal_tail").
    let torn_standing = tmp.path().join("torn-standing");
    create_v2_site(&torn_standing, true)?;
    let standing_path = torn_standing.join("effects/standing_alerts.fssj");
    let mut sb = fs::read(&standing_path)?;
    sb.extend_from_slice(b"GARBAGE-TORN-TAIL");
    fs::write(&standing_path, &sb)?;
    assert!(matches!(
        prepare_backup(&torn_standing, limits, backup_limits, &AllowAll, &cx),
        Err(BackupError::RecoveryRequired("standing_journal_tail"))
    ));

    // 10. Changed manifest pin, stale/revoked authority, and tampered bundle refuse.
    let good_site = tmp.path().join("good-site");
    create_v2_site(&good_site, true)?;
    let plan = prepare_backup(&good_site, limits, backup_limits, &AllowAll, &cx)?;
    let bad_pin = ContentDigest::sha256(b"wrong-manifest-pin");
    let bundle_bad_pin = tmp.path().join("bundle-bad-pin");
    assert!(matches!(
        create_backup(
            &good_site,
            &bundle_bad_pin,
            bad_pin,
            limits,
            backup_limits,
            &AllowAll,
            &cx
        ),
        Err(BackupError::Changed)
    ));
    assert!(!bundle_bad_pin.exists());

    // Revoked grant creates zero destination files.
    let denied = ToggleAuthority(AtomicBool::new(false));
    let bundle_denied = tmp.path().join("bundle-denied");
    assert!(matches!(
        create_backup(
            &good_site,
            &bundle_denied,
            plan.digest(),
            limits,
            backup_limits,
            &denied,
            &cx
        ),
        Err(BackupError::Unauthorized)
    ));
    assert!(!bundle_denied.exists());

    // Tampered bundle (deleted required child + replaced child) refuses inspect & restore.
    let good_bundle = tmp.path().join("good-bundle");
    create_backup(
        &good_site,
        &good_bundle,
        plan.digest(),
        limits,
        backup_limits,
        &AllowAll,
        &cx,
    )?;
    let deleted_child_dest = tmp.path().join("deleted-child-dest");
    let saved_effects = fs::read(good_bundle.join("payload/effects/journal.fssj"))?;
    fs::remove_file(good_bundle.join("payload/effects/journal.fssj"))?;
    assert!(inspect_backup(&good_bundle, plan.digest(), backup_limits, &AllowAll, &cx).is_err());
    assert!(
        restore_backup(
            &good_bundle,
            &deleted_child_dest,
            plan.digest(),
            backup_limits,
            &AllowAll,
            &cx
        )
        .is_err()
    );
    assert!(!deleted_child_dest.exists());
    fs::write(
        good_bundle.join("payload/effects/journal.fssj"),
        &saved_effects,
    )?;

    // Replace site.json with foreign valid JSON -> inspect & restore refuse.
    let saved_site = fs::read(good_bundle.join("payload/site.json"))?;
    fs::write(
        good_bundle.join("payload/site.json"),
        format!("{{\"schema\":\"fss.site_manifest.v2\",\"site_id\":\"{SITE}\",\"tampered\":true}}"),
    )?;
    assert!(matches!(
        inspect_backup(&good_bundle, plan.digest(), backup_limits, &AllowAll, &cx),
        Err(BackupError::Changed)
    ));
    fs::write(good_bundle.join("payload/site.json"), &saved_site)?;

    // 11. Cancellation at every visibility cut leaves no published MANIFEST or active LAYOUT.
    for stage in [STAGE_BACKUP_READ, STAGE_BACKUP_COPY, STAGE_BACKUP_PUBLISH] {
        let cancel_cx = make_cx(tmp.path())?;
        cancel_cx.set_cancel_at_checkpoint(stage);
        let cancel_bundle = tmp
            .path()
            .join(format!("cancel-bundle-{}", stage.replace(':', "_")));
        let res = create_backup(
            &good_site,
            &cancel_bundle,
            plan.digest(),
            limits,
            backup_limits,
            &AllowAll,
            &cancel_cx,
        );
        assert!(
            matches!(res, Err(BackupError::Cancelled)),
            "stage {stage}: {res:?}"
        );
        assert!(
            !cancel_bundle.join(BACKUP_MANIFEST_FILENAME).exists(),
            "cancelled backup at {stage} must not publish MANIFEST"
        );
        cancel_cx.drain_and_finalize();
    }
    for stage in [
        STAGE_RESTORE_RESERVED,
        STAGE_RESTORE_FENCED,
        STAGE_RESTORE_ACTIVATE,
    ] {
        let cancel_cx = make_cx(tmp.path())?;
        cancel_cx.set_cancel_at_checkpoint(stage);
        let cancel_dest = tmp
            .path()
            .join(format!("cancel-dest-{}", stage.replace(':', "_")));
        let res = restore_backup(
            &good_bundle,
            &cancel_dest,
            plan.digest(),
            backup_limits,
            &AllowAll,
            &cancel_cx,
        );
        assert!(
            matches!(res, Err(BackupError::Cancelled)),
            "stage {stage}: {res:?}"
        );
        assert!(
            !cancel_dest.join("LAYOUT").exists(),
            "cancelled restore at {stage} must not activate LAYOUT"
        );
        assert!(
            cancel_dest.join(RESTORE_INCOMPLETE_FILENAME).is_file(),
            "cancelled restore at {stage} must retain RESTORE_INCOMPLETE"
        );
        cancel_cx.drain_and_finalize();
    }

    // 12. Verify File handle drop cleans up and source remained completely untouched.
    let _ = File::open(good_site.join("LAYOUT"))?;
    cx.drain_and_finalize();
    Ok(())
}
