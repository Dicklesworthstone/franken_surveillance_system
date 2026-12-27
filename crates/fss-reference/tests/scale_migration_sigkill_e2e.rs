#![forbid(unsafe_code)]
//! Real OS `SIGKILL` mid-migration recovery & v1→v2 live replay orient speedup suite (`QL-SCALE-001`).
//!
//! 1. Constructs a rich multi-camera v1 `ReferenceDeployment` (events, multi-revision
//!    corroborations, durable alert effects, active legal holds, per-sensor privacy masks,
//!    completed deletions/tombstones, unreferenced spool orphan, and `agent/` state).
//! 2. Executes **6 real child-process `SIGKILL` crash cuts** across all migration phases
//!    (`reserve_destination`, `stream_ledger`, `pack_objects`, `publish_virtual_roots`,
//!    `materialize_projections` and `copy_effects_and_agent`), proving `.migrate-incomplete`
//!    fails closed with `ERR-DEPLOYMENT-MIGRATE-INCOMPLETE-001` and the v1 source remains
//!    100% byte-for-byte untouched!
//! 3. Executes clean v1→v2 migration, independently verifies cryptographic equivalence via
//!    `MigrationEquivalenceReceipt::verify_equivalence`, then measures both complete
//!    deployment reads, Brief orientations and fingerprints. The separate warm counter
//!    and cold store benchmarks cannot satisfy the full orientation gates.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    AgentView, BudgetVector, CapsuleId, CaptureInterval, ContentDigest, DecisionPath,
    EventHypothesis, EventId, EventKind, EventState, IdempotencyKey, ObligationId, OperationId,
    PrincipalId, ProbabilityInterval, SensorId, StreamId, TimestampNs,
};
use fss_ledger::{
    DurableReferenceLedger, EpochLedgerConfig, IncompleteTailPolicy, MerkleEpochLedger,
};
use fss_object::{InMemoryObjectStore, ObjectLimits};
use fss_pack::DurabilityMode;
use fss_projection_store::{
    HistoryChainMode, MvccProjectionStore, NoopPayloadResolver, ProjectionRecoveryMode,
    ProjectionStore, ProjectionStoreConfig, WalSyncPolicy,
};
use fss_reference::agent_orient::projection_bridge::ProjectionBridge;
use fss_reference::agent_orient::{
    CLAIM_EFFECT_JOURNAL, DeploymentHistory, DeploymentSnapshot, OrientLimits, OrientRequest,
    StandingCoverage, orient_deployment, read_deployment,
};
use fss_reference::deletion::holds::{
    CAP_HOLD_COMMIT, CAP_HOLD_PREPARE, HoldRequest, HoldState, commit_hold, preview_hold,
};
use fss_reference::deletion::{CommitOutcome, commit_deletion, plan_deletion};
use fss_reference::ingest::privacy_mask::{PrivacyMaskPolicy, declare_mask, preview_mask};
use fss_reference::ingest::{FileFormatHint, FileIngestAdapter, FileIngestRequest};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::migration::{
    DeploymentFormatVersion, ERR_DEPLOYMENT_MIGRATE_INCOMPLETE_001, MIGRATE_INCOMPLETE_FILENAME,
    MigrationError, MigrationRequest, detect_deployment_format, migrate_v1_to_v2,
    migrate_v1_to_v2_with_progress, require_v2_deployment,
};
use fss_reference::{
    DeliveryPlan, MockModelScript, MockModelSpec, MockSemanticLabel, PrepareAlertParams,
    ReferenceDeployment, ReferenceModelObservation, ReferencePolicyAction, ReferencePolicyDecision,
    ReplayCx, VirtualCameraSpec, evaluate_unknown_presence, execute_mock_model,
    policy_decision_path, run_reference_capture,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

#[path = "../../fss-projection-store/tests/support/scale_evidence.rs"]
mod scale_evidence;
#[path = "../../fss-projection-store/tests/support/scale_run.rs"]
mod scale_run;

const SITE: &str = "site:scale-migration-sigkill";
const PRINCIPAL: &str = "principal:scale-migration-operator";
const BENCH_ITERS: usize = 30;

const MIGRATION_CUT_STAGES: [&str; 6] = [
    "reserve_destination",
    "stream_ledger",
    "pack_objects",
    "publish_virtual_roots",
    "materialize_projections",
    "copy_effects_and_agent",
];

static MIG_WS_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempMigWorkspace(PathBuf);

impl TempMigWorkspace {
    fn new(tag: &str) -> TestResult<Self> {
        let id = MIG_WS_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-scale-mig-{tag}-{}-{id}", std::process::id()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempMigWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn log_output_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("FSS_SCALE_LOG_DIR")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("target/test-logs/scale-benchmark")
}

fn make_authority() -> TestResult<ContextAuthority> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:scale-migration".to_owned(),
        operation_id: OperationId::parse("operation:scale-migration")?,
        principal: PRINCIPAL.to_owned(),
        capabilities: vec![
            "ADP-REPLAY-001".to_owned(),
            CAP_HOLD_PREPARE.to_owned(),
            CAP_HOLD_COMMIT.to_owned(),
        ],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(128 * 1024 * 1024)
            .storage_operations(32_768)
            .build()?,
        privacy_scope: "privacy:scale".to_owned(),
        retention_scope: "retention:scale".to_owned(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    authority.validate()?;
    Ok(authority)
}

fn ingest_mjpeg_camera(
    ws: &Path,
    deployment: &mut ReferenceDeployment,
    cx: &ReplayCx,
    cam_name: &str,
    gray: u8,
) -> TestResult<ContentDigest> {
    let path = ws.join(format!("{cam_name}.mjpeg"));
    let bytes = encode_jpeg(
        32,
        32,
        &[gray; 1024],
        &JpegConfig {
            quality: 90,
            subsampling: Subsampling::Grayscale,
            restart_interval: 0,
            custom_markers: Vec::new(),
        },
    )?;
    fs::write(&path, bytes)?;
    let req = FileIngestRequest::new(
        path,
        SensorId::parse(format!("sensor:{cam_name}"))?,
        StreamId::parse(format!("stream:{cam_name}"))?,
    )
    .with_receive_time(TimestampNs(1_700_000_000_000))
    .with_format_hint(FileFormatHint::JpegStream);
    Ok(FileIngestAdapter::ingest(req, cx, deployment)?.import_identity)
}

fn make_hypothesized_event(event_id: &EventId, idx: u64) -> TestResult<EventHypothesis> {
    let event = EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id: event_id.clone(),
        revision: 1,
        supersedes: None,
        state: EventState::Hypothesized,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::new(
            TimestampNs(10_000 + i128::from(idx) * 1_000),
            TimestampNs(20_000 + i128::from(idx) * 1_000),
        )?,
        uncertainty_reason: Some("initial camera motion".to_owned()),
        zone_ids: vec![format!("zone:cam-{:02}", idx % 6)],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.4, 0.88)?,
        evidence: Vec::new(),
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"scale-mig-policy-v1"),
            fingerprint: ContentDigest::sha256(format!("scale-mig-fp-{idx}").as_bytes()),
            abstained: true,
            abstention_reason: Some("awaiting multi-domain corroboration".to_owned()),
        },
    };
    event.verify()?;
    Ok(event)
}

fn build_multicam_v1_deployment(ws: &Path) -> TestResult<PathBuf> {
    let v1_root = ws.join("v1-multicam");
    let authority = make_authority()?;
    let cx = ReplayCx::from_context_authority(&authority, v1_root.clone())?;
    let mut dep = ReferenceDeployment::open(&v1_root, SITE, &cx)?;

    // 1. 24 events across 6 zones, including 4 corroborated multi-revision events + durable alerts!
    let mut scratch_objects = InMemoryObjectStore::new(ObjectLimits::new(4096, 64 * 1024 * 1024));
    let mut scratch_captures = DurableReferenceLedger::open(
        ws.join("scratch-captures.journal"),
        "site:scale-mig-captures",
        IncompleteTailPolicy::Reject,
    )?;

    for idx in 0..24_u64 {
        let ev_id = EventId::parse(format!("event:scale-mig:{idx:03}"))?;
        let rev1_decision = ReferencePolicyDecision {
            event: make_hypothesized_event(&ev_id, idx)?,
            action: ReferencePolicyAction::Hold,
        };
        let rev1_receipt = dep.publish_event(&rev1_decision, &cx)?;

        if idx < 4 {
            let mut observations = Vec::new();
            for (lane, seed_off) in [("east", 11_u64), ("west", 29_u64)] {
                let spec = VirtualCameraSpec {
                    capture_id: CapsuleId::parse(format!("capture:sm:{idx:02}:{lane}"))?,
                    sensor_id: SensorId::parse(format!("sensor:sm:{idx:02}:{lane}"))?,
                    seed: 100 + idx * 17 + seed_off,
                    packet_count: 2,
                    packet_bytes: 32,
                    start_ns: 10_000 + i128::from(idx) * 1_000,
                    period_ns: 1_000_000,
                    uncertainty_ns: 100,
                };
                let capture = run_reference_capture(
                    &spec,
                    &DeliveryPlan::identity(spec.packet_count)?,
                    &mut scratch_objects,
                    &mut scratch_captures,
                )?;
                let model = MockModelSpec::new(
                    format!("mock:sm:{idx:02}:{lane}:v1"),
                    MockModelScript::Fixed {
                        label: MockSemanticLabel::PersonLike,
                        probability: ProbabilityInterval::new(0.97, 1.0)?,
                    },
                )?;
                let result = execute_mock_model(&model, &capture, &mut scratch_objects)?;
                observations.push(ReferenceModelObservation::new(
                    result,
                    format!("power:sm:{idx:02}:{lane}"),
                    CaptureInterval::new(
                        TimestampNs(10_000 + i128::from(idx) * 1_000),
                        TimestampNs(20_000 + i128::from(idx) * 1_000),
                    )?,
                )?);
            }
            let mut rev2_decision = evaluate_unknown_presence(ev_id.clone(), observations)?;
            rev2_decision.event.revision = 2;
            rev2_decision.event.supersedes = Some(rev1_receipt.event_revision_digest);
            rev2_decision.event.decision_path = policy_decision_path(
                &rev2_decision.event.event_id,
                &rev2_decision.event.evidence,
                rev2_decision.event.state,
                rev2_decision.action,
            );
            rev2_decision.event.verify()?;
            for digest in &rev2_decision.event.model_receipts {
                let _ = dep.stage_payload(scratch_objects.read_verified(*digest)?)?;
            }
            let rev2_receipt = dep.publish_event(&rev2_decision, &cx)?;

            let (effects_journal, authority_ledger) = dep.effects_and_ledger();
            let _alert = effects_journal.prepare_alert(PrepareAlertParams {
                decision: &rev2_decision,
                event_receipt: &rev2_receipt,
                authority: authority_ledger,
                operation_id: OperationId::parse(format!("op:sm:alert:{idx:02}"))?,
                idempotency_key: IdempotencyKey::parse(format!("idem:sm:alert:{idx:02}"))?,
                obligation_id: ObligationId::parse(format!("obl:sm:alert:{idx:02}"))?,
                channel: "ops-webhook".to_owned(),
                now: TimestampNs(5_000_000 + i128::from(idx) * 1_000),
            })?;
        }
    }

    // 2. 8 camera footage imports: 4 held under legal holds, 2 deleted to completion, 2 unheld live.
    let mut held_imports = Vec::new();
    let mut deleted_imports = Vec::new();
    for cam in 0..8_u8 {
        let name = format!("cam_{cam:02}");
        let imp = ingest_mjpeg_camera(ws, &mut dep, &cx, &name, 32 + cam * 24)?;
        if cam < 4 {
            held_imports.push((cam, imp));
        } else if cam < 6 {
            deleted_imports.push(imp);
        }
    }

    for &(cam, imp) in &held_imports {
        let hold_req = HoldRequest {
            hold_id: format!("hold-sm-{cam:02}"),
            import_identity: imp,
            state: HoldState::Held,
            reason: format!("Legal hold on camera {cam:02} incident clip"),
        };
        let preview = preview_hold(&dep, &hold_req, &authority, &cx)?;
        let _ = commit_hold(
            &mut dep,
            &hold_req,
            preview.record.approval(),
            &authority,
            &cx,
        )?;
    }

    // 3. 8 per-sensor privacy mask policies.
    for cam in 0..8_u8 {
        let sensor = SensorId::parse(format!("sensor:cam_{cam:02}"))?;
        let policy = PrivacyMaskPolicy::new(sensor, [1280, 720], &[[16, 16, 120, 80]])?;
        let preview = preview_mask(&dep, &policy)?;
        let _ = declare_mask(&mut dep, &policy, preview.approval, &cx)?;
    }

    // 4. Completed deletions for 2 camera imports (generating tombstones & retracted roots).
    for del_imp in deleted_imports {
        let plan = plan_deletion(&dep, del_imp, &cx)?;
        assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);
        let plan_digest = plan.digest()?;
        let approval = fss_reference::deletion::approval_digest(plan_digest, SITE, PRINCIPAL)?;
        let receipt = commit_deletion(&mut dep, plan_digest, approval, PRINCIPAL, &cx)?;
        assert_eq!(receipt.outcome, CommitOutcome::Completed);
    }

    // 5. Explicit unreferenced v1 spool orphan (must never be adopted or mutated in v1).
    let _orphan = dep.stage_payload(b"scale-migration-explicit-v1-orphan-bytes")?;

    drop(dep);
    cx.drain_and_finalize();

    // 6. Populate agent/ files to verify byte-for-byte agent preservation.
    fs::create_dir_all(v1_root.join("agent/handoffs"))?;
    fs::write(
        v1_root.join("agent/handoffs/latest.txt"),
        b"handoff-v1-scale-migration-checkpoint\n",
    )?;

    Ok(v1_root)
}

fn directory_sha256_inventory(root: &Path) -> TestResult<BTreeMap<String, ContentDigest>> {
    let mut map = BTreeMap::new();
    walk_inventory(root, root, &mut map)?;
    Ok(map)
}

fn walk_inventory(
    base: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, ContentDigest>,
) -> TestResult {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.is_dir() {
            walk_inventory(base, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path)?;
            out.insert(rel, ContentDigest::sha256(&bytes));
        }
    }
    Ok(())
}

fn nearest_rank(samples: &[u64], percent: usize) -> u64 {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = (sorted.len() * percent).div_ceil(100) - 1;
    sorted[idx]
}

fn total_ns(ns: &[u64]) -> u128 {
    assert!(!ns.is_empty() && ns.iter().all(|&n| n > 0));
    ns.iter().copied().map(u128::from).sum()
}

fn mean_us(ns: &[u64]) -> f64 {
    total_ns(ns) as f64 / (ns.len() as f64 * 1_000.0)
}

fn diagnostic(ns: &[u64]) -> String {
    format!(
        concat!(
            "{{\"samples_ns\":{:?},\"total_ns\":{},",
            "\"p50_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"mean_us\":{:.2}}}"
        ),
        ns,
        total_ns(ns),
        nearest_rank(ns, 50),
        nearest_rank(ns, 95),
        nearest_rank(ns, 99),
        mean_us(ns)
    )
}

struct OrientTrial<'a> {
    format: &'static str,
    root: &'a Path,
    expected: &'a DeploymentSnapshot,
    fingerprint: ContentDigest,
    samples_ns: Vec<u64>,
}

impl OrientTrial<'_> {
    fn measure(
        &mut self,
        request: &OrientRequest,
        limits: &OrientLimits,
        receipt: ContentDigest,
        position: usize,
    ) -> TestResult<String> {
        let clock = Instant::now();
        let snapshot = read_deployment(self.root, limits)?;
        let answer = orient_deployment(&snapshot, request, limits)?;
        let fingerprint = std::hint::black_box(answer.capsule().decision_fingerprint()?);
        let ns = u64::try_from(clock.elapsed().as_nanos())?;

        // Keep verification and telemetry outside both clocks. Every sample must
        // reproduce its own full, receipt-bound control and measured I/O work.
        assert!(ns > 0);
        assert!(
            &snapshot == self.expected,
            "deployment changed during orientation"
        );
        assert_eq!(fingerprint, self.fingerprint);
        assert_eq!(answer.capsule().principal_id, request.principal);
        assert_eq!(answer.capsule().anchor, snapshot.anchor);
        assert_eq!(answer.view, request.view);
        self.samples_ns.push(ns);
        Ok(format!(
            concat!(
                "{{\"schema\":\"fss.migration_orient_sample.v1\",\"format\":\"{}\",",
                "\"iteration\":{},\"position\":{},\"operation\":\"read_deployment+orient_deployment+decision_fingerprint\",",
                "\"view\":\"{}\",\"principal\":\"{}\",\"budget_tokens\":null,",
                "\"request_digest\":\"{}\",\"receipt_digest\":\"{}\",\"state_root\":\"{}\",",
                "\"history_root\":\"{}\",\"sequence\":{},\"fingerprint\":\"{}\",",
                "\"events\":{},\"files_read\":{},\"bytes_read\":{},\"elapsed_ns\":{}}}"
            ),
            self.format,
            self.samples_ns.len(),
            position,
            request.view.id(),
            request.principal.as_str(),
            request.digest_at(&snapshot.anchor),
            receipt,
            snapshot.anchor.state_root,
            snapshot.ledger_root,
            snapshot.anchor.commit_sequence,
            fingerprint,
            snapshot.events.len(),
            snapshot.files_read,
            snapshot.bytes_read,
            ns,
        ))
    }

    fn total_ns(&self) -> u128 {
        total_ns(&self.samples_ns)
    }

    fn summary(&self) -> String {
        let ns = &self.samples_ns;
        assert_eq!(ns.len(), BENCH_ITERS);
        format!(
            concat!(
                "{{\"samples\":{},\"fingerprint\":\"{}\",\"total_ns\":{},",
                "\"p50_ns\":{},\"p95_ns\":{},\"p99_ns\":{},\"mean_us\":{:.2}}}"
            ),
            ns.len(),
            self.fingerprint,
            self.total_ns(),
            nearest_rank(ns, 50),
            nearest_rank(ns, 95),
            nearest_rank(ns, 99),
            mean_us(ns),
        )
    }
}

/// Child worker invoked by parent via `std::env::current_exe()` and killed mid-migration via `SIGKILL`.
#[test]
fn migration_sigkill_child_entrypoint() -> TestResult {
    if std::env::var("FSS_MIGRATE_SIGKILL_CHILD").as_deref() != Ok("1") {
        return Ok(());
    }
    let src = PathBuf::from(std::env::var("FSS_MIGRATE_SRC")?);
    let dst = PathBuf::from(std::env::var("FSS_MIGRATE_DST")?);
    let target_stage = std::env::var("FSS_MIGRATE_TARGET_STAGE")?;
    let req = MigrationRequest::new(&src, &dst);

    let _ = migrate_v1_to_v2_with_progress(&req, &|| false, &mut |ev| {
        if ev.stage == target_stage {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "\nKILL_NOW:{}", ev.stage);
            let _ = out.flush();
            // Hold briefly at this exact post-sentinel migration stage so parent's real OS SIGKILL
            // deterministically hits this phase before `.migrate-incomplete` is removed!
            thread::sleep(Duration::from_secs(5));
        }
    })?;
    Ok(())
}

fn run_migration_sigkill_cut(
    v1_root: &Path,
    dest_v2: &Path,
    target_stage: &str,
    attempt: &mut scale_evidence::Attempt<'_>,
) -> TestResult {
    let mut child = Command::new(std::env::current_exe()?);
    child
        .arg("--exact")
        .arg("migration_sigkill_child_entrypoint")
        .arg("--nocapture")
        .env("FSS_MIGRATE_SIGKILL_CHILD", "1")
        .env("FSS_MIGRATE_SRC", v1_root)
        .env("FSS_MIGRATE_DST", dest_v2)
        .env("FSS_MIGRATE_TARGET_STAGE", target_stage);
    let expected = format!("KILL_NOW:{target_stage}");
    let outcome = attempt.run(
        &mut child,
        &expected,
        Duration::from_secs(15),
        Duration::ZERO,
    )?;
    if outcome.signal != Some(9) || outcome.ack_lines.as_slice() != [expected] {
        return Err("wrong migration interruption point".into());
    }
    Ok(())
}

#[test]
fn migration_sigkill_recovery_and_v1_to_v2_orient_speedup_benchmark() -> TestResult {
    let producer = scale_run::Producer::new(log_output_dir())?;
    let mut campaign = scale_evidence::Campaign::new(producer.clone(), "migration_speedup")?;
    let ws = TempMigWorkspace::new("e2e")?;
    let v1_root = build_multicam_v1_deployment(&ws.0)?;
    let source_before = directory_sha256_inventory(&v1_root)?;

    let mut input = fss_core::CanonicalEncoder::new();
    input.text("fss.migration_cut_input.v1");
    for (name, digest) in &source_before {
        input.text(name);
        input.digest(*digest);
    }
    let source = ContentDigest::sha256(&input.finish_checked()?);

    // -----------------------------------------------------------------------
    // Part 1: 6 real OS SIGKILL crash cuts across every post-sentinel migration stage
    // -----------------------------------------------------------------------
    for (idx, stage) in MIGRATION_CUT_STAGES.iter().enumerate() {
        let dest_cut = ws.0.join(format!("v2-sigkill-cut-{idx:02}-{stage}"));
        let mut attempt = campaign.begin(idx + 1, stage, 0, source)?;
        run_migration_sigkill_cut(&v1_root, &dest_cut, stage, &mut attempt)?;
        let prefix = directory_sha256_inventory(&dest_cut)?.len();
        attempt.recovered(prefix as u64)?;

        // 1. `.migrate-incomplete` sentinel MUST exist and fail closed!
        assert!(
            dest_cut.join(MIGRATE_INCOMPLETE_FILENAME).is_file(),
            "missing .migrate-incomplete after SIGKILL at stage {stage}"
        );
        assert!(matches!(
            detect_deployment_format(&dest_cut)?,
            DeploymentFormatVersion::MigrateIncomplete { .. }
        ));
        let refused = require_v2_deployment(&dest_cut);
        match refused {
            Err(err @ MigrationError::IncompleteMigration { .. }) => {
                assert_eq!(err.stable_id(), ERR_DEPLOYMENT_MIGRATE_INCOMPLETE_001);
            }
            other => {
                return Err(
                    format!("expected IncompleteMigration for cut {stage}, got {other:?}").into(),
                );
            }
        }

        // 2. Source v1 deployment MUST remain 100% byte-for-byte untouched!
        let source_now = directory_sha256_inventory(&v1_root)?;
        assert_eq!(
            source_before, source_now,
            "v1 source mutated during SIGKILL migration cut at stage {stage}"
        );

        attempt.finish(&format!(
            "{{\"schema\":\"fss.migration_scale.v1\",\"record_type\":\"sigkill_cut\",\"cut_index\":{},\"stage\":\"{}\",\"killed_by_sigkill\":true,\"sentinel_present\":true,\"error_id\":\"{}\",\"source_v1_untouched\":true,\"source_digest\":\"{source}\",\"recovered_files\":{prefix}}}",
            idx + 1,
            stage,
            ERR_DEPLOYMENT_MIGRATE_INCOMPLETE_001
        ))?;
    }

    // -----------------------------------------------------------------------
    // Part 2: Clean v1 -> v2 migration + independent cryptographic equivalence proof
    // -----------------------------------------------------------------------
    let dest_v2 = ws.0.join("v2-clean");
    let mig_start = Instant::now();
    let req = MigrationRequest::new(&v1_root, &dest_v2);
    let receipt = migrate_v1_to_v2(&req, &|| false)?;
    let migration_ms = mig_start.elapsed().as_secs_f64() * 1_000.0;

    assert_eq!(
        source_before,
        directory_sha256_inventory(&v1_root)?,
        "v1 source mutated during clean migration"
    );
    receipt.verify_equivalence(&v1_root, &dest_v2)?;
    assert_eq!(receipt.events_migrated, 24);
    assert_eq!(receipt.holds_migrated, 4);
    assert_eq!(receipt.masks_migrated, 8);
    assert!(receipt.tombstones_migrated >= 2);
    assert_eq!(receipt.agent_files_verified, 1);

    // -----------------------------------------------------------------------
    // Part 3: Measure the same complete read, Brief capsule and fingerprint twice.
    // -----------------------------------------------------------------------
    let limits = OrientLimits::default();
    let orient_req = OrientRequest {
        view: AgentView::Brief,
        principal: PrincipalId::parse(PRINCIPAL)?,
        budget_tokens: None,
    };

    let earlier = read_deployment(&v1_root, &limits)?;
    let pristine = directory_sha256_inventory(&dest_v2)?;
    let uninitialized = read_deployment(&dest_v2, &limits)?;
    assert_eq!(earlier.standing_coverage, StandingCoverage::Separate);
    assert_eq!(
        uninitialized.standing_coverage,
        StandingCoverage::Unavailable
    );
    assert_eq!(
        earlier.effect_journal_digest,
        uninitialized.effect_journal_digest
    );
    assert_eq!(
        earlier.effect_journal_root,
        uninitialized.effect_journal_root
    );
    let missing = orient_deployment(&uninitialized, &orient_req, &limits)?;
    let cell = missing
        .capsule()
        .frame
        .knowledge_cells
        .iter()
        .find(|cell| cell.claim_id() == CLAIM_EFFECT_JOURNAL)
        .ok_or("missing effects claim")?;
    assert_eq!(cell.knowledge_state(), fss_core::KnowledgeState::Unknown);
    assert_eq!(pristine, directory_sha256_inventory(&dest_v2)?);
    // A migration alone cannot attest prior standing deliveries. Use a second,
    // brand-new fixture for the positive comparison. Only its first journal
    // owner can establish an explicitly empty standing history.
    let dest_v2 = ws.0.join("v2-first-owner");
    let initialized = migrate_v1_to_v2(&MigrationRequest::new(&v1_root, &dest_v2), &|| false)?;
    assert_eq!(initialized.receipt_digest, receipt.receipt_digest);
    let path = dest_v2.join("effects/standing_alerts.fssj");
    assert!(!path.try_exists()?);
    let owner = fss_reference::DurableEffectJournal::open_exclusive(&path)?;
    assert_eq!(owner.operations().count(), 0);
    drop(owner);
    let standing = ContentDigest::sha256(&fs::read(&path)?);
    let target_before = directory_sha256_inventory(&dest_v2)?;
    let later = read_deployment(&dest_v2, &limits)?;
    assert_eq!(earlier.anchor, receipt.source_v1_anchor);
    assert_eq!(later.anchor, receipt.dest_v2_anchor);
    assert_eq!(earlier.ledger_root, receipt.source_v1_ledger_root);
    assert_eq!(later.ledger_root, receipt.dest_v2_history_root);
    let joined = |primary| {
        let mut e = fss_core::CanonicalEncoder::new();
        e.text("fss.agent_standing_effects.v1");
        e.digest(primary);
        e.digest(standing);
        ContentDigest::sha256(&e.finish())
    };
    assert_eq!(
        joined(earlier.effect_journal_digest),
        later.effect_journal_digest
    );
    assert_eq!(
        joined(earlier.effect_journal_root),
        later.effect_journal_root
    );
    assert_eq!(earlier.completed_imports, later.completed_imports);
    assert_eq!(earlier.coverage, later.coverage);
    assert_eq!(earlier.source_coverage, later.source_coverage);
    assert_eq!(earlier.native_coverage, later.native_coverage);
    let legacy = DeploymentHistory::read(&v1_root, &limits)?;
    let history = DeploymentHistory::read(&dest_v2, &limits)?;
    let basis = history
        .verified_migration_basis()
        .ok_or("missing migration basis")?;
    assert_eq!(basis.receipt_digest(), receipt.receipt_digest);
    assert_eq!(basis.migration_anchor(), &later.anchor);
    assert_eq!(earlier.deletions.entries().len(), 2);
    assert_eq!(later.deletions.entries().len(), 2);
    for (left, right) in earlier
        .deletions
        .entries()
        .iter()
        .zip(later.deletions.entries())
    {
        assert_eq!(left.plan, right.plan);
        assert_eq!(left.plan_digest, right.plan_digest);
        assert_eq!(left.completion_digest, right.completion_digest);
        // The deletion basis map certifies preconditions, not completion
        // positions. Check both post-commit anchors in their own verified prefixes.
        let a = left
            .completion_anchor
            .as_ref()
            .ok_or("source deletion incomplete")?;
        let b = right
            .completion_anchor
            .as_ref()
            .ok_or("native deletion incomplete")?;
        assert_eq!(a.commit_sequence, b.commit_sequence);
        assert!(a.commit_sequence <= basis.migrated_through());
        let mut position = legacy.head();
        position.commit_sequence = a.commit_sequence;
        assert_eq!(
            &legacy.roots_at(position).ok_or("source deletion anchor")?.0,
            a
        );
        assert_eq!(
            &history
                .roots_at(position)
                .ok_or("native deletion anchor")?
                .0,
            b
        );
    }
    assert_eq!(
        later.standing_coverage,
        StandingCoverage::Verified(standing)
    );
    use fss_reference::doctor::{DoctorSeverity, DoctorVerdict, inspect_deployment};
    assert_eq!(earlier.doctor_verdict, DoctorVerdict::AttentionRequired);
    assert_eq!(later.doctor_verdict, DoctorVerdict::Healthy);
    let report = inspect_deployment(&v1_root);
    let attention = report
        .checks
        .iter()
        .flat_map(|c| &c.findings)
        .filter(|f| f.severity == DoctorSeverity::Attention)
        .map(|f| f.kind.as_str())
        .collect::<Vec<_>>();
    assert_eq!(attention, ["unreferenced_objects"]);
    assert!(
        receipt
            .source_unreferenced_orphans
            .contains(&ContentDigest::sha256(
                b"scale-migration-explicit-v1-orphan-bytes"
            ))
    );
    assert_eq!(earlier.unrooted_spool, later.unrooted_spool);
    assert_eq!(earlier.position, later.position);
    assert_eq!(earlier.family_counts, later.family_counts);
    assert_eq!(earlier.operations, later.operations);
    assert_eq!(earlier.obligations, later.obligations);
    assert_eq!(earlier.events.len(), later.events.len());
    for (a, b) in earlier.events.iter().zip(&later.events) {
        assert_eq!(a.event, b.event);
        assert_eq!(a.revisions, b.revisions);
        assert_eq!(a.event_root, b.event_root);
        assert_eq!(a.revision_digest, b.revision_digest);
        assert_eq!(a.committed_sequence, b.committed_sequence);
        assert_eq!(a.tamper, b.tamper);
    }
    let original = orient_deployment(&earlier, &orient_req, &limits)?;
    let migrated = orient_deployment(&later, &orient_req, &limits)?;
    assert_eq!(original.headline_event, migrated.headline_event);
    assert_eq!(original.target_tokens, migrated.target_tokens);
    assert_eq!(original.open_obligations, migrated.open_obligations);
    assert_eq!(
        original.indeterminate_effects,
        migrated.indeterminate_effects
    );
    assert_eq!(
        original.privacy_generation_id,
        migrated.privacy_generation_id
    );
    assert_eq!(
        original.candidate_world_count,
        migrated.candidate_world_count
    );
    assert_eq!(
        original.aggregated_world_count,
        migrated.aggregated_world_count
    );
    let mut expected = original.degradation.clone();
    let warning =
        "The deployment doctor reports attention_required; only the committed prefix was read.";
    let offset = expected
        .iter()
        .position(|s| s == warning)
        .ok_or("V1 orphan warning missing")?;
    expected.remove(offset);
    assert_eq!(expected, migrated.degradation);
    assert_eq!(
        original.capsule().completeness,
        migrated.capsule().completeness
    );
    assert_eq!(original.capsule().frame.now, migrated.capsule().frame.now);
    let mut risks = original.capsule().frame.at_risk.clone();
    let offset = risks
        .iter()
        .position(|s| s == "fss doctor: attention_required.")
        .ok_or("V1 orphan risk missing")?;
    risks.remove(offset);
    assert_eq!(risks, migrated.capsule().frame.at_risk);
    assert_eq!(
        original.capsule().frame.unknown,
        migrated.capsule().frame.unknown
    );
    assert_eq!(original.capsule().frame.next, migrated.capsule().frame.next);
    assert_eq!(
        original.capsule().frame.knowledge_cells.len(),
        migrated.capsule().frame.knowledge_cells.len()
    );
    for (a, b) in original
        .capsule()
        .frame
        .knowledge_cells
        .iter()
        .zip(&migrated.capsule().frame.knowledge_cells)
    {
        assert_eq!(a.claim_id(), b.claim_id());
        assert_eq!(a.knowledge_state(), b.knowledge_state());
        assert_eq!(a.provenance(), b.provenance());
        assert_eq!(a.hypothesis(), b.hypothesis());
        if a.claim_id() == CLAIM_EFFECT_JOURNAL {
            assert_eq!(b.knowledge_state(), fss_core::KnowledgeState::Known);
            assert!(b.statement().starts_with("Primary and standing effects"));
        } else {
            assert_eq!(a.statement(), b.statement());
        }
    }
    let mut v1 = OrientTrial {
        format: "v1",
        root: &v1_root,
        expected: &earlier,
        fingerprint: original.capsule().decision_fingerprint()?,
        samples_ns: Vec::with_capacity(BENCH_ITERS),
    };
    let mut v2 = OrientTrial {
        format: "v2",
        root: &dest_v2,
        expected: &later,
        fingerprint: migrated.capsule().decision_fingerprint()?,
        samples_ns: Vec::with_capacity(BENCH_ITERS),
    };
    let mut output = fs::File::create_new(producer.directory.join("migration_orient.jsonl"))?;
    let mut primary = Vec::new();
    for i in 0..BENCH_ITERS {
        let order = if i % 2 == 0 {
            [&mut v1, &mut v2]
        } else {
            [&mut v2, &mut v1]
        };
        for (position, trial) in order.into_iter().enumerate() {
            let row = trial.measure(&orient_req, &limits, receipt.receipt_digest, position + 1)?;
            let line = producer.bind(&row);
            writeln!(primary, "{line}")?;
            writeln!(output, "{line}")?;
        }
        output.sync_data()?;
    }
    let samples_digest = ContentDigest::sha256(&primary);
    let full_ratio = v1.total_ns() as f64 / v2.total_ns() as f64;
    let full_p99 = nearest_rank(&v2.samples_ns, 99);
    assert_eq!(source_before, directory_sha256_inventory(&v1_root)?);
    assert_eq!(target_before, directory_sha256_inventory(&dest_v2)?);

    // Opening a mutable bridge publishes derived files. Run it on a private
    // byte-for-byte fixture and never give that writer the actual migration input.
    let bridge_root = ws.0.join("v1-decoupled");
    for relative in source_before.keys() {
        let path = bridge_root.join(relative);
        fs::create_dir_all(path.parent().ok_or("missing fixture parent")?)?;
        fs::copy(v1_root.join(relative), path)?;
    }
    assert_eq!(source_before, directory_sha256_inventory(&bridge_root)?);
    let v1_bridge = ProjectionBridge::open_or_catch_up(&bridge_root, &limits)?;
    let mut v1_decoupled_ns = Vec::with_capacity(BENCH_ITERS);
    for _ in 0..BENCH_ITERS {
        let t0 = Instant::now();
        let (orient, _, _) = v1_bridge.orient_decoupled(&orient_req, &limits)?;
        let _fp = orient.capsule().decision_fingerprint()?;
        v1_decoupled_ns.push(u64::try_from(t0.elapsed().as_nanos())?);
    }

    // v2 MerkleEpochLedger + MvccProjectionStore (cold open + warm O(1) MVCC orient_summary!).
    let v2_proj_cfg = ProjectionStoreConfig {
        durability: DurabilityMode::Fsync,
        wal_sync: WalSyncPolicy::FlushOnly,
        history_mode: HistoryChainMode::V2MerkleEpoch,
        ..ProjectionStoreConfig::default()
    };
    let open_v2_mvcc = || -> TestResult<MvccProjectionStore> {
        let epoch_ledger = MerkleEpochLedger::open(
            dest_v2.join("ledger"),
            SITE,
            EpochLedgerConfig::default(),
            IncompleteTailPolicy::Reject,
        )?;
        let store = MvccProjectionStore::open_or_rebuild_with_config(
            dest_v2.join("projections/mvcc"),
            &epoch_ledger,
            &NoopPayloadResolver,
            v2_proj_cfg,
        )?;
        Ok(store)
    };

    let v2_store = open_v2_mvcc()?;
    assert_eq!(
        v2_store.recovery_report().mode,
        ProjectionRecoveryMode::LoadedCurrent
    );
    assert_eq!(
        v2_store.snapshot_latest().state_digest(),
        receipt.projection_state_digest
    );
    let left = v1_bridge.store().snapshot_latest();
    let right = v2_store.snapshot_latest();
    for cam in 0..8_u8 {
        let id = SensorId::parse(format!("sensor:cam_{cam:02}"))?;
        let policy = PrivacyMaskPolicy::new(id.clone(), [1280, 720], &[[16, 16, 120, 80]])?;
        let mask = right
            .get_privacy_mask(&id)
            .ok_or("missing migrated privacy policy")?;
        assert_eq!(Some(mask), left.get_privacy_mask(&id));
        assert_eq!(mask.policy_digest, policy.digest());
        if cam < 4 {
            let hold_id = format!("hold-sm-{cam:02}");
            let hold = right.get_hold(&hold_id).ok_or("missing migrated hold")?;
            assert_eq!(Some(hold), left.get_hold(&hold_id));
            assert!(hold.active);
        }
    }
    assert_eq!(source_before, directory_sha256_inventory(&v1_root)?);
    // Each cold sample must acquire the actual writer lease. A retained
    // validation writer would turn the first open into a contention test.
    drop(right);
    drop(v2_store);
    let mut v2_cold_ns = Vec::with_capacity(BENCH_ITERS);
    for _ in 0..BENCH_ITERS {
        let t0 = Instant::now();
        let store = open_v2_mvcc()?;
        let sum = store.snapshot_latest().orient_summary();
        assert_eq!(sum.total_events, 24);
        assert_eq!(sum.active_holds, 4);
        assert_eq!(sum.privacy_masks, 8);
        v2_cold_ns.push(u64::try_from(t0.elapsed().as_nanos())?);
        assert_eq!(
            store.recovery_report().mode,
            ProjectionRecoveryMode::LoadedCurrent
        );
        assert_eq!(
            store.snapshot_latest().state_digest(),
            receipt.projection_state_digest
        );
    }

    let v2_store = open_v2_mvcc()?;
    assert_eq!(
        v2_store.recovery_report().mode,
        ProjectionRecoveryMode::LoadedCurrent
    );
    assert_eq!(
        v2_store.snapshot_latest().state_digest(),
        receipt.projection_state_digest
    );
    let mut v2_mvcc_ns = Vec::with_capacity(200);
    for _ in 0..200 {
        let t0 = Instant::now();
        let sum = v2_store.snapshot_latest().orient_summary();
        assert_eq!(sum.total_events, 24);
        assert_eq!(sum.active_holds, 4);
        assert_eq!(sum.privacy_masks, 8);
        v2_mvcc_ns.push(u64::try_from(t0.elapsed().as_nanos())?);
    }

    let v1_mean = mean_us(&v1.samples_ns);
    let v2_mvcc_p99 = nearest_rank(&v2_mvcc_ns, 99);
    let speedup_mvcc_vs_v1 = v1_mean / mean_us(&v2_mvcc_ns);
    let speedup_v2_cold_vs_v1 = v1_mean / mean_us(&v2_cold_ns);
    let speedup_decoupled_vs_v1 = v1_mean / mean_us(&v1_decoupled_ns);

    // Also verify v2 MVCC anchor matches migrated ledger head exactly.
    assert_eq!(
        v2_store.head_anchor().commit_sequence,
        receipt.dest_v2_anchor.commit_sequence
    );

    let summary_line = format!(
        concat!(
            "{{\"schema\":\"fss.migration_scale.v2\",\"record_type\":\"speedup_summary\",",
            "\"sigkill_cuts_passed\":{},\"equivalence_verified\":true,",
            "\"migration_wall_ms\":{:.3},",
            "\"batches_migrated\":{},\"objects_migrated\":{},\"roots_migrated\":{},",
            "\"events_migrated\":{},\"holds_migrated\":{},\"masks_migrated\":{},\"tombstones_migrated\":{},",
            "\"receipt\":{},\"source_digest\":\"{}\",\"samples_digest\":\"{}\",",
            "\"fresh_migration_standing\":\"unknown\",\"fresh_migration_fingerprint\":\"{}\",",
            "\"timed_standing\":\"verified_empty\",\"standing_digest\":\"{}\",",
            "\"v1_attention\":\"unreferenced_objects\",\"v2_attention\":null,",
            "\"v1_full_orient\":{},\"v2_full_orient\":{},\"speedup_v2_full_vs_v1\":{:.6},",
            "\"v2_mvcc_work\":\"warm_orient_summary_counters\",",
            "\"v2_cold_work\":\"cold_open_and_orient_summary_counters\",",
            "\"v1_decoupled_orient\":{},\"v2_cold_open_orient\":{},\"v2_mvcc_orient\":{},",
            "\"speedup_v2_mvcc_vs_v1\":{:.2},",
            "\"speedup_v2_cold_vs_v1\":{:.2},",
            "\"speedup_decoupled_vs_v1\":{:.2}}}"
        ),
        MIGRATION_CUT_STAGES.len(),
        migration_ms,
        receipt.batches_migrated,
        receipt.objects_migrated,
        receipt.roots_migrated,
        receipt.events_migrated,
        receipt.holds_migrated,
        receipt.masks_migrated,
        receipt.tombstones_migrated,
        receipt.to_json(),
        source,
        samples_digest,
        missing.capsule().decision_fingerprint()?,
        standing,
        v1.summary(),
        v2.summary(),
        full_ratio,
        diagnostic(&v1_decoupled_ns),
        diagnostic(&v2_cold_ns),
        diagnostic(&v2_mvcc_ns),
        speedup_mvcc_vs_v1,
        speedup_v2_cold_vs_v1,
        speedup_decoupled_vs_v1,
    );
    campaign.summary(&summary_line)?;

    println!("{summary_line}");

    assert!(
        v1.total_ns() * v2_mvcc_ns.len() as u128 >= 5 * total_ns(&v2_mvcc_ns) * BENCH_ITERS as u128,
        "expected >= 5x v2 MVCC orient speedup over v1 full replay, observed {speedup_mvcc_vs_v1:.2}x"
    );
    assert!(
        v2_mvcc_p99 < 10_000_000,
        "v2 MVCC orient p99={v2_mvcc_p99}ns exceeded 10ms budget"
    );
    assert!(
        v1.total_ns() >= 5 * v2.total_ns() && full_p99 < 10_000_000,
        "full V2 Brief needs >=5x and p99 <10ms, measured {full_ratio:.6}x and {full_p99} ns"
    );

    Ok(())
}
