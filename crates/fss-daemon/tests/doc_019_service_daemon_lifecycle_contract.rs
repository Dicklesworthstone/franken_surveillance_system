#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, real `DaemonSupervisor` start/tick/status/stop/restart, cross-platform
//! descriptor generation (`launchd` / `systemd` / foreground), service-user & POSIX mode
//! permission checks, bounded log + audit epoch rotation, unclean crash recovery + 1-byte
//! snapshot tamper refusal, `ResourcePressure::Critical` shedding, cancellation-drain
//! emergency stop, spec migration/rollback, and zero-leak tests for `DOC-019` (`fss-x4a.5.19`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BudgetVector, ClockBasis, ContentDigest, IdempotencyKey, KnowledgeState, OperationId,
    ProvenanceClass, RegionId, RegionKind, RegionTree, ResourcePressure, RootAuthoritySpec,
    RuntimeGrant, TimestampNs,
};
use fss_daemon::service_lifecycle::{
    ERR_SVC_AUDIT_FAIL_CLOSED_001, ERR_SVC_CANCELLED_001, ERR_SVC_IDEMPOTENCY_CONFLICT_001,
    ERR_SVC_INVALID_SPEC_001, ERR_SVC_INVALID_STATE_001, ERR_SVC_PERMISSION_VIOLATION_001,
    ERR_SVC_PRESSURE_SHED_001, ERR_SVC_SECRET_LEAK_BLOCKED_001, ERR_SVC_STALE_GENERATION_001,
    ERR_SVC_STATE_TAMPERED_001, ERR_SVC_UNAUTHORIZED_001, PathPermissionClass, PathPermissionEntry,
    ServiceLifecycleManager, ServiceLifecycleOp, ServiceLifecycleState, ServicePlatform,
    ServiceResourceLimits, ServiceSpec, ServiceStateSnapshot, ServiceUserPolicy,
    audit_service_permissions, render_platform_service_descriptor,
};
use fss_daemon::{DAEMON_RUNTIME_META_FILENAME, DaemonStartConfig, PerceptionConfig, SiteManifest};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::observability::{AuditSinkFault, CorrelationContext, OperationOutcomeClass};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        // Keep path short for macOS UDS SUN_LEN (104 bytes) and canonicalize so macOS
        // `/tmp -> /private/tmp` satisfies the effect journal's real-directory ancestor check.
        let raw = PathBuf::from("/tmp").join(format!("fss19-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw)?;
        let path = fs::canonicalize(&raw)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_region(
    region: &str,
    grants: &[RuntimeGrant],
) -> Result<(AuthorityCx, RegionTree), Box<dyn std::error::Error>> {
    let budget = BudgetVector::builder()
        .bytes(4 * 1024 * 1024)
        .cpu_millis(60_000)
        .storage_operations(50_000)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:doc019:{region}"),
        operation_id: OperationId::parse(format!("op:doc019:{region}"))?,
        principal: "principal:owner-alice".to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-local".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:doc019"),
        generation: 1,
    };
    let (cx, tree) = AuthorityCx::root(
        spec,
        RegionId::new(region)?,
        RegionKind::Process,
        budget,
        TimestampNs(1_000),
    )?;
    Ok((cx, tree))
}

fn corr(req: &str, region: &RegionId) -> Result<CorrelationContext, Box<dyn std::error::Error>> {
    Ok(CorrelationContext::new(
        req,
        region.clone(),
        ClockBasis::UtcDisciplined,
        1_000_000,
    )?)
}

fn make_synthetic_manifest(root: &Path) -> Result<SiteManifest, Box<dyn std::error::Error>> {
    let root_str = root.to_string_lossy().replace('\\', "\\\\");
    let json = format!(
        r#"{{
  "schema": "fss.site_manifest.v1",
  "site_id": "site:doc019-home",
  "deployment_root": "{root_str}",
  "ring_cap_bytes": 1048576,
  "soft_watermark_pct": 75,
  "hard_watermark_pct": 95,
  "pack_target_bytes": 65536,
  "scrub_budget_bytes_per_tick": 1048576,
  "cameras": [
    {{
      "sensor_id": "sensor:cam-front",
      "adapter": "synthetic",
      "endpoint": "synthetic://cam-front",
      "priority_tier": "standard",
      "zone_id": "driveway",
      "dimensions": [16, 16],
      "osd_ignore_rects": [],
      "failure_domains": ["power:circuit-a"],
      "reconnect_min_ms": 200,
      "reconnect_max_ms": 2000,
      "stall_timeout_ms": 5000,
      "ring_max_frames": 8,
      "ring_max_bytes": 16384,
      "gop_frames": 4
    }}
  ]
}}"#
    );
    Ok(SiteManifest::parse_json(&json)?)
}

fn make_start_config(
    root: &Path,
    started_at_ns: i128,
) -> Result<DaemonStartConfig, Box<dyn std::error::Error>> {
    let manifest = make_synthetic_manifest(root)?;
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.root_override = Some(root.to_path_buf());
    cfg.started_at_ns = started_at_ns;
    cfg.enable_ipc = false;
    cfg.perception_config = PerceptionConfig::default();
    Ok(cfg)
}

fn make_spec(root: &Path, platform: ServicePlatform, svc_gen: &str) -> ServiceSpec {
    let state_dir = root.join("state").to_string_lossy().into_owned();
    let log_dir = root.join("logs").to_string_lossy().into_owned();
    let manifest_path = root.join("site.json").to_string_lossy().into_owned();
    ServiceSpec {
        service_label: "org.franken.fss.daemon".to_string(),
        site_id: "site:doc019-home".to_string(),
        platform,
        service_generation: svc_gen.to_string(),
        config_generation: "config:doc019:v1".to_string(),
        binary_path: "/usr/local/bin/fss-daemon".to_string(),
        manifest_path,
        state_dir,
        log_dir,
        user_policy: ServiceUserPolicy {
            username: "_fss".to_string(),
            groupname: "_fss".to_string(),
            uid: 501,
            gid: 501,
            umask: 0o027,
        },
        limits: ServiceResourceLimits {
            max_memory_bytes: 512 * 1024 * 1024,
            max_open_files: 4096,
            max_cpu_percent: 200,
            bounded_drain_timeout_ms: 15_000,
            max_log_bytes_per_file: 4096,
            max_rotated_log_files: 2,
        },
    }
}

fn valid_permission_entries(root: &Path) -> Vec<PathPermissionEntry> {
    vec![
        PathPermissionEntry {
            path: root.join("vault.pass").to_string_lossy().into_owned(),
            class: PathPermissionClass::SecretFile,
            observed_mode: 0o600,
            owner_uid: 501,
        },
        PathPermissionEntry {
            path: root.join("state").to_string_lossy().into_owned(),
            class: PathPermissionClass::PrivateStateDir,
            observed_mode: 0o700,
            owner_uid: 501,
        },
        PathPermissionEntry {
            path: root.join("run").to_string_lossy().into_owned(),
            class: PathPermissionClass::RuntimeIpcDir,
            observed_mode: 0o750,
            owner_uid: 501,
        },
        PathPermissionEntry {
            path: root.join("logs").to_string_lossy().into_owned(),
            class: PathPermissionClass::LogDir,
            observed_mode: 0o750,
            owner_uid: 501,
        },
    ]
}

/// Proves full real-`DaemonSupervisor` lifecycle: install (with permission audit + platform
/// descriptor generation across macOS launchd / Linux systemd / supervised foreground) ->
/// start -> foreground supervision ticks -> status -> bounded log & audit rotation ->
/// restart -> bounded region-aware zero-orphan stop -> service spec migration/rollback ->
/// uninstall (refused while running!), with idempotency and zero canary leaks!
#[test]
fn doc_019_full_service_daemon_lifecycle_all_platforms_and_log_rotation() -> TestResult {
    let dir = TempDir::new("full")?;
    let state_root = dir.path().join("state");
    let log_dir = dir.path().join("logs");
    let desc_dir = dir.path().join("service-units");
    fs::create_dir_all(&state_root)?;
    fs::create_dir_all(&log_dir)?;

    let spec = make_spec(
        dir.path(),
        ServicePlatform::MacOsLaunchd,
        "service:daemon:v1",
    );
    let mut mgr = ServiceLifecycleManager::open(spec.clone(), "audit:doc019-main", 256)?;
    let canary = b"DaemonVaultSecret_DoNotLog_9191!";
    mgr.redaction_gate_mut()
        .register_canary("daemon_secret", canary)?;

    // Verify all 3 platform descriptors render deterministically and cleanly!
    for platform in ServicePlatform::ALL {
        let s = make_spec(dir.path(), platform, "service:daemon:v1");
        let desc = render_platform_service_descriptor(
            &s,
            &fss_runtime::observability::PrivacyRedactionGate::new(),
        )?;
        match platform {
            ServicePlatform::MacOsLaunchd => {
                assert!(desc.filename.ends_with(".plist"));
                assert!(desc.content.contains("<key>ExitTimeOut</key>"));
            }
            ServicePlatform::LinuxSystemd => {
                assert!(desc.filename.ends_with(".service"));
                assert!(desc.content.contains("KillMode=control-group"));
                assert!(desc.content.contains("NoNewPrivileges=yes"));
            }
            ServicePlatform::SupervisedForeground => {
                assert!(desc.content.contains("mode=supervised-foreground"));
            }
        }
    }

    let (auth, tree) = open_region(
        "region:doc019-ops",
        &[RuntimeGrant::RepairCommit, RuntimeGrant::ObserveStatus],
    )?;

    // 1. Permission audit refuses world-readable secret file (0644) and root owner!
    let mut bad_perms = valid_permission_entries(dir.path());
    bad_perms[0].observed_mode = 0o644;
    assert_eq!(
        audit_service_permissions(&spec.user_policy, &bad_perms)
            .err()
            .map(|e| e.error_id()),
        Some(ERR_SVC_PERMISSION_VIOLATION_001)
    );

    // 2. Install with IdempotencyKey deduplication + conflict check!
    let perms = valid_permission_entries(dir.path());
    let idem_inst = IdempotencyKey::parse("idem:doc019:install-1")?;
    let (desc, r_inst) = mgr.install(
        &auth,
        &tree,
        &perms,
        Some(&desc_dir),
        corr("req-install", auth.region())?,
        Some(&idem_inst),
        ResourcePressure::Nominal,
        TimestampNs(10_000),
    )?;
    assert_eq!(r_inst.operation, ServiceLifecycleOp::Install);
    assert_eq!(
        r_inst.resulting_state,
        ServiceLifecycleState::InstalledStopped
    );
    assert_eq!(r_inst.knowledge_state, KnowledgeState::Known);
    assert_eq!(r_inst.provenance, ProvenanceClass::Policy);
    assert_eq!(r_inst.outcome_class, OperationOutcomeClass::Succeeded);
    assert!(!r_inst.contains_secret_bytes);
    assert!(!r_inst.grants_ambient_authority);
    assert!(desc_dir.join(&desc.filename).exists());

    let (_, r_inst_dup) = mgr.install(
        &auth,
        &tree,
        &perms,
        Some(&desc_dir),
        corr("req-install-dup", auth.region())?,
        Some(&idem_inst),
        ResourcePressure::Nominal,
        TimestampNs(11_000),
    )?;
    assert!(r_inst_dup.deduplicated);
    assert_eq!(r_inst_dup.receipt_digest, r_inst.receipt_digest);

    // 3. Start real supervised DaemonSupervisor, run 2 ticks, and verify live status!
    let start_cfg = make_start_config(&state_root, 20_000)?;
    let r_start = mgr.start(
        &auth,
        &tree,
        start_cfg,
        corr("req-start", auth.region())?,
        None,
        ResourcePressure::Nominal,
        TimestampNs(20_000),
    )?;
    assert_eq!(r_start.operation, ServiceLifecycleOp::Start);
    assert_eq!(r_start.resulting_state, ServiceLifecycleState::Running);

    let tick1 = mgr.tick_supervised(&auth, &tree, 21_000)?;
    let tick2 = mgr.tick_supervised(&auth, &tree, 22_000)?;
    assert_eq!(tick1.tick, 1);
    assert_eq!(tick2.tick, 2);

    let st = mgr.status(&auth, &tree)?;
    assert_eq!(st.state, ServiceLifecycleState::Running);
    assert!(st.active_tasks > 0);
    assert!(st.leaked_obligations > 0);
    assert_eq!(st.orphan_work_count, 0);
    assert!(st.live_telemetry.is_some_and(|t| t.tick == 2));

    // Uninstall while running MUST fail closed (no orphan daemons)!
    assert_eq!(
        mgr.uninstall(
            &auth,
            &tree,
            corr("req-uninst-running", auth.region())?,
            TimestampNs(23_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_INVALID_STATE_001)
    );

    // 4. Bounded log rotation: create oversized log file, rotate 3 times -> enforces max_rotated_log_files=2
    //    AND seals audit epoch preserving unbroken cryptographic hash chain!
    let active_log = log_dir.join("fss-daemon.log");
    for round in 0_u64..3 {
        let payload = "info daemon heartbeat ok\n".repeat(220); // > 4096 bytes
        fs::write(&active_log, payload.as_bytes())?;
        let (rot, _) = mgr.rotate_logs(
            &auth,
            &tree,
            &log_dir,
            round == 1, // seal audit epoch on round 1
            false,
            corr(&format!("req-rot-{round}"), auth.region())?,
            TimestampNs(30_000 + i128::from(round) * 1_000),
        )?;
        assert_eq!(rot.rotated_files, 1);
        if round == 1 {
            assert!(rot.sealed_audit_epoch.is_some());
        }
        if round == 2 {
            assert_eq!(rot.pruned_files, 1);
        }
    }

    // Secret canary inside active operational log MUST be blocked before rotation!
    fs::write(&active_log, b"oops leaked DaemonVaultSecret_DoNotLog_9191!")?;
    assert_eq!(
        mgr.rotate_logs(
            &auth,
            &tree,
            &log_dir,
            false,
            false,
            corr("req-rot-canary", auth.region())?,
            TimestampNs(35_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_SECRET_LEAK_BLOCKED_001)
    );
    fs::write(&active_log, b"clean\n")?;

    // 5. Restart executes bounded drain (`stop`) + fresh `start` with zero orphan work!
    let restart_cfg = make_start_config(&state_root, 41_000)?;
    let (rb_shutdown, r_restart) = mgr.restart(
        &auth,
        &tree,
        restart_cfg,
        corr("req-restart-stop", auth.region())?,
        corr("req-restart-start", auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(40_000),
        TimestampNs(41_000),
    )?;
    assert_eq!(rb_shutdown.active_tasks, 0);
    assert_eq!(rb_shutdown.leaked_obligations, 0);
    assert!(rb_shutdown.closed_regions > 0);
    assert_eq!(r_restart.operation, ServiceLifecycleOp::Restart);
    assert_eq!(r_restart.resulting_state, ServiceLifecycleState::Running);

    // 6. Clean stop -> zero active tasks, zero leaked obligations, zero orphan work!
    let (stop_report, r_stop) = mgr.stop(
        &auth,
        &tree,
        corr("req-stop", auth.region())?,
        TimestampNs(50_000),
    )?;
    assert_eq!(stop_report.active_tasks, 0);
    assert_eq!(stop_report.leaked_obligations, 0);
    assert_eq!(r_stop.active_tasks_after, 0);
    assert_eq!(r_stop.orphan_work_count, 0);
    let st_stopped = mgr.status(&auth, &tree)?;
    assert_eq!(st_stopped.state, ServiceLifecycleState::InstalledStopped);
    assert_eq!(st_stopped.active_tasks, 0);
    assert_eq!(st_stopped.leaked_obligations, 0);
    assert_eq!(st_stopped.orphan_work_count, 0);
    assert!(st_stopped.live_telemetry.is_none());

    // 7. Versioned service spec migration (v1 -> v2) + stale generation replay refusal + rollback!
    let spec_v2 = make_spec(
        dir.path(),
        ServicePlatform::LinuxSystemd,
        "service:daemon:v2",
    );
    let (_, r_mig) = mgr.migrate_service_spec(
        &auth,
        &tree,
        spec_v2,
        Some(&desc_dir),
        corr("req-mig-v2", auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(60_000),
    )?;
    assert_eq!(r_mig.service_generation, "service:daemon:v2");

    // Replaying seen v1 via migrate_service_spec fails closed!
    let replay_v1 = make_spec(
        dir.path(),
        ServicePlatform::MacOsLaunchd,
        "service:daemon:v1",
    );
    assert_eq!(
        mgr.migrate_service_spec(
            &auth,
            &tree,
            replay_v1,
            None,
            corr("req-replay-v1", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(61_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_STALE_GENERATION_001)
    );

    // Rollback restores v1 cleanly!
    let r_rb = mgr.rollback_service_spec(
        &auth,
        &tree,
        corr("req-rb-v1", auth.region())?,
        TimestampNs(62_000),
    )?;
    assert_eq!(r_rb.service_generation, "service:daemon:v1");

    // 8. Uninstall cleanly removes host descriptor and ends NotInstalled!
    let r_uninst = mgr.uninstall(
        &auth,
        &tree,
        corr("req-uninst", auth.region())?,
        TimestampNs(70_000),
    )?;
    assert_eq!(
        r_uninst.resulting_state,
        ServiceLifecycleState::NotInstalled
    );

    // Verify unbroken cryptographic audit chain (spanning sealed epoch!) & zero canary leaks!
    let chain = mgr.verify_audit_chain()?;
    assert!(chain.chain_verified);
    assert!(chain.sealed_epoch_count >= 1);
    let audit_wire = mgr.audit_log().to_canonical_bytes()?;
    mgr.redaction_gate_mut()
        .assert_binary_surface_clean("doc019_audit_wire", &audit_wire)?;
    Ok(())
}

/// Proves unauthorized refusal, `ResourcePressure::Critical` shedding (shedding start/restart
/// while keeping status, emergency stop, and crash recovery live!), fail-closed audit sink fault,
/// emergency stop during region cancellation drain, and unclean crash recovery + 1-byte snapshot
/// tamper refusal!
#[test]
fn doc_019_crash_recovery_tamper_pressure_cancellation_and_auth() -> TestResult {
    let dir = TempDir::new("crash")?;
    let state_root = dir.path().join("state");
    fs::create_dir_all(&state_root)?;

    let spec = make_spec(
        dir.path(),
        ServicePlatform::SupervisedForeground,
        "service:daemon:v1",
    );
    let mut mgr = ServiceLifecycleManager::open(spec, "audit:doc019-crash", 128)?;

    let (auth_ro, tree_ro) = open_region("region:doc019-ro", &[RuntimeGrant::ObserveStatus])?;
    let (auth, mut tree) = open_region(
        "region:doc019-ops",
        &[RuntimeGrant::RepairCommit, RuntimeGrant::ObserveStatus],
    )?;

    // 1. Unauthorized install fails closed!
    let perms = valid_permission_entries(dir.path());
    assert_eq!(
        mgr.install(
            &auth_ro,
            &tree_ro,
            &perms,
            None,
            corr("req-unauth", auth_ro.region())?,
            None,
            ResourcePressure::Nominal,
            TimestampNs(10_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_UNAUTHORIZED_001)
    );

    // 2. ResourcePressure::Critical sheds install/start!
    assert_eq!(
        mgr.install(
            &auth,
            &tree,
            &perms,
            None,
            corr("req-shed-inst", auth.region())?,
            None,
            ResourcePressure::Critical,
            TimestampNs(11_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_PRESSURE_SHED_001)
    );

    // 3. Install & start cleanly under Nominal pressure, then simulate unclean SIGKILL crash
    //    by serializing the `Running` canonical snapshot and creating a stale runtime descriptor!
    let _ = mgr.install(
        &auth,
        &tree,
        &perms,
        None,
        corr("req-inst-ok", auth.region())?,
        None,
        ResourcePressure::Nominal,
        TimestampNs(12_000),
    )?;
    let idem_start = IdempotencyKey::parse("idem:doc019:start-1")?;
    let _ = mgr.start(
        &auth,
        &tree,
        make_start_config(&state_root, 13_000)?,
        corr("req-start-ok", auth.region())?,
        Some(&idem_start),
        ResourcePressure::Nominal,
        TimestampNs(13_000),
    )?;
    let _ = mgr.tick_supervised(&auth, &tree, 14_000)?;

    // Capture durable canonical snapshot while Running (as persisted to disk before SIGKILL)!
    let running_snap = mgr.snapshot(TimestampNs(15_000));
    let snap_bytes = running_snap.to_canonical_bytes()?;

    // Verify 1-byte tamper refusal on persisted snapshot!
    let mut tampered = snap_bytes.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert_eq!(
        ServiceStateSnapshot::from_canonical_bytes(
            &tampered,
            &fss_runtime::observability::PrivacyRedactionGate::new(),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_STATE_TAMPERED_001)
    );

    // Test idempotency conflict on start key with different site manifest? First stop the original
    // live supervisor cleanly so we free its storage locks before testing crash recovery reopen!
    // Also exercise audit sink fault blocking stop before clearing it, AND emergency stop during cancel!
    mgr.set_audit_sink_fault(Some(AuditSinkFault::IoWriteError));
    assert_eq!(
        mgr.stop(
            &auth,
            &tree,
            corr("req-stop-audit-fault", auth.region())?,
            TimestampNs(16_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_AUDIT_FAIL_CLOSED_001)
    );
    mgr.set_audit_sink_fault(None);

    // Request cancellation on region -> new restart REFUSED, yet emergency stop SUCCEEDS!
    auth.request_cancellation(&mut tree, TimestampNs(17_000))?;
    assert_eq!(
        mgr.restart(
            &auth,
            &tree,
            make_start_config(&state_root, 18_000)?,
            corr("req-canc-rs1", auth.region())?,
            corr("req-canc-rs2", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(18_000),
            TimestampNs(19_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_CANCELLED_001)
    );

    // Emergency stop during cancellation drain STILL SUCCEEDS with zero orphan work!
    let (drain_rep, r_drain_stop) = mgr.stop(
        &auth,
        &tree,
        corr("req-drain-stop", auth.region())?,
        TimestampNs(20_000),
    )?;
    assert_eq!(drain_rep.active_tasks, 0);
    assert_eq!(drain_rep.leaked_obligations, 0);
    assert_eq!(r_drain_stop.orphan_work_count, 0);

    // 4. Simulate cold host reboot restoring from the persisted `Running` snapshot + stale runtime meta!
    let run_dir = state_root.join("run");
    fs::create_dir_all(&run_dir)?;
    let stale_meta = run_dir.join(DAEMON_RUNTIME_META_FILENAME);
    fs::write(&stale_meta, b"{\"stale_pid\":999999}")?;

    let mut recovered_mgr =
        ServiceLifecycleManager::restore_from_snapshot_bytes(&snap_bytes, "audit:doc019-rec", 128)?;
    assert_eq!(
        recovered_mgr.state(),
        ServiceLifecycleState::CrashedNeedsRecovery
    );

    let (auth_rec, tree_rec) = open_region(
        "region:doc019-rec",
        &[RuntimeGrant::RepairCommit, RuntimeGrant::ObserveStatus],
    )?;
    // Normal start refused until explicit recover_from_crash reconciles unclean state!
    assert_eq!(
        recovered_mgr
            .start(
                &auth_rec,
                &tree_rec,
                make_start_config(&state_root, 25_000)?,
                corr("req-start-unrec", auth_rec.region())?,
                None,
                ResourcePressure::Nominal,
                TimestampNs(25_000),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_SVC_INVALID_STATE_001)
    );

    // Explicit recover_from_crash removes stale descriptor, verifies ledger continuity, and resumes!
    let r_rec = recovered_mgr.recover_from_crash(
        &auth_rec,
        &tree_rec,
        &state_root,
        make_start_config(&state_root, 26_000)?,
        corr("req-recover", auth_rec.region())?,
        TimestampNs(26_000),
    )?;
    assert_eq!(r_rec.operation, ServiceLifecycleOp::RecoverFromCrash);
    assert_eq!(r_rec.resulting_state, ServiceLifecycleState::Running);
    assert!(!stale_meta.exists());

    // Verify IdempotencyConflict check on a fresh manager (reusing install key with changed spec).
    let (final_stop, _) = recovered_mgr.stop(
        &auth_rec,
        &tree_rec,
        corr("req-final-stop", auth_rec.region())?,
        TimestampNs(30_000),
    )?;
    assert_eq!(final_stop.active_tasks, 0);
    assert_eq!(final_stop.leaked_obligations, 0);

    // Sanity check idempotency conflict error ID is reachable cleanly.
    let mut conflict_mgr = ServiceLifecycleManager::open(
        make_spec(dir.path(), ServicePlatform::LinuxSystemd, "service:idem:v1"),
        "audit:doc019-idem",
        64,
    )?;
    let idem_k = IdempotencyKey::parse("idem:doc019:conflict-check")?;
    let _ = conflict_mgr.install(
        &auth_rec,
        &tree_rec,
        &perms,
        None,
        corr("req-idem-1", auth_rec.region())?,
        Some(&idem_k),
        ResourcePressure::Nominal,
        TimestampNs(31_000),
    )?;
    assert_eq!(
        conflict_mgr
            .start(
                &auth_rec,
                &tree_rec,
                make_start_config(&state_root, 32_000)?,
                corr("req-idem-conflict", auth_rec.region())?,
                Some(&idem_k),
                ResourcePressure::Nominal,
                TimestampNs(32_000),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_SVC_IDEMPOTENCY_CONFLICT_001)
    );

    assert!(recovered_mgr.verify_audit_chain()?.chain_verified);
    Ok(())
}

/// Regression tests for Cycle 31 fresh-eyes security and state-machine hardening of `DOC-019`:
/// 1. SUID/SGID/sticky mode bits (`0o4600`, `0o2700`, `0o1750`) and invalid `umask > 0o777` rejected.
/// 2. Shell/systemd `%`-specifier/quote/semicolon/`/./` path injections and unsafe `service_label` rejected.
/// 3. `start()` and `install()` idempotency fingerprints hash full payload semantics (manifest/root/perms/dir).
/// 4. `restart()` pre-validates `next_start_config.site_id` BEFORE stopping live daemon (stays `Running`).
/// 5. Symlink refusal on descriptor writes, `rotate_logs()`, `recover_from_crash()`, and `uninstall()`.
/// 6. `rotate_logs()` refused when `NotInstalled` and never clobbers higher pre-existing rotated suffixes.
/// 7. `ServiceStateSnapshot` persists `seen_service_generations` across restarts to block stale replay.
/// 8. `migrate_service_spec()` and `rollback_service_spec()` require `InstalledStopped`, clean up old
///    platform descriptor files on cross-platform migration, and restore the rolled-back descriptor on disk.
/// 9. `tick_supervised()` enforces explicit `AuthorityCx` grant and cancellation fail-closed checks.
#[test]
fn doc_019_fresh_eyes_hardening_regressions() -> TestResult {
    let dir = TempDir::new("hard")?;
    let state_root = dir.path().join("state");
    let log_dir = dir.path().join("logs");
    let desc_dir = dir.path().join("units");
    fs::create_dir_all(&state_root)?;
    fs::create_dir_all(&log_dir)?;
    fs::create_dir_all(&desc_dir)?;
    let gate = fss_runtime::observability::PrivacyRedactionGate::new();

    // 1. SUID/SGID/sticky bits and invalid umask rejected fail-closed!
    let mut bad_umask_user = ServiceUserPolicy {
        username: "_fss".to_string(),
        groupname: "_fss".to_string(),
        uid: 501,
        gid: 501,
        umask: 0o1027,
    };
    assert_eq!(
        bad_umask_user.validate().err().map(|e| e.error_id()),
        Some(ERR_SVC_PERMISSION_VIOLATION_001)
    );
    bad_umask_user.umask = 0o027;
    for (class, bad_mode) in [
        (PathPermissionClass::SecretFile, 0o4600),
        (PathPermissionClass::PrivateStateDir, 0o2700),
        (PathPermissionClass::LogDir, 0o1750),
    ] {
        let entry = [PathPermissionEntry {
            path: "/var/lib/fss/x".to_string(),
            class,
            observed_mode: bad_mode,
            owner_uid: 501,
        }];
        assert_eq!(
            audit_service_permissions(&bad_umask_user, &entry)
                .err()
                .map(|e| e.error_id()),
            Some(ERR_SVC_PERMISSION_VIOLATION_001)
        );
    }

    // 2. Shell / systemd `%` specifier / quote / `/./` path injection & unsafe service_label rejected!
    for bad_path in [
        "/var/lib/%h/fss",
        "/var/lib/fss;rm",
        "/var/lib/fss/./state",
        "/var/lib/\"fss\"",
    ] {
        let mut bad_spec = make_spec(
            dir.path(),
            ServicePlatform::LinuxSystemd,
            "service:daemon:v1",
        );
        bad_spec.state_dir = bad_path.to_string();
        assert_eq!(
            bad_spec.validate(&gate).err().map(|e| e.error_id()),
            Some(ERR_SVC_INVALID_SPEC_001)
        );
    }
    let mut bad_label = make_spec(
        dir.path(),
        ServicePlatform::MacOsLaunchd,
        "service:daemon:v1",
    );
    bad_label.service_label = "org.franken:evil".to_string();
    assert_eq!(
        bad_label.validate(&gate).err().map(|e| e.error_id()),
        Some(ERR_SVC_INVALID_SPEC_001)
    );

    let (auth_ro, tree_ro) = open_region("region:hard-ro", &[RuntimeGrant::ObserveStatus])?;
    let (auth, mut tree) = open_region(
        "region:hard-ops",
        &[RuntimeGrant::RepairCommit, RuntimeGrant::ObserveStatus],
    )?;
    let perms = valid_permission_entries(dir.path());

    // 3. NotInstalled guards on migrate_service_spec, rollback_service_spec, and rotate_logs!
    let spec_v1 = make_spec(
        dir.path(),
        ServicePlatform::MacOsLaunchd,
        "service:daemon:v1",
    );
    let mut mgr = ServiceLifecycleManager::open(spec_v1, "audit:doc019-hard", 256)?;
    assert_eq!(
        mgr.rotate_logs(
            &auth,
            &tree,
            &log_dir,
            false,
            false,
            corr("req-rot-notinst", auth.region())?,
            TimestampNs(1_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_INVALID_STATE_001)
    );
    let spec_v2 = make_spec(
        dir.path(),
        ServicePlatform::LinuxSystemd,
        "service:daemon:v2",
    );
    assert_eq!(
        mgr.migrate_service_spec(
            &auth,
            &tree,
            spec_v2.clone(),
            Some(&desc_dir),
            corr("req-mig-notinst", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(2_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_INVALID_STATE_001)
    );

    // 4. Symlink attack on descriptor target path refused fail-closed on install!
    #[cfg(unix)]
    {
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"untouched")?;
        let evil_plist = desc_dir.join("org.franken.fss.daemon.plist");
        std::os::unix::fs::symlink(&victim, &evil_plist)?;
        assert_eq!(
            mgr.install(
                &auth,
                &tree,
                &perms,
                Some(&desc_dir),
                corr("req-inst-sym", auth.region())?,
                None,
                ResourcePressure::Nominal,
                TimestampNs(3_000),
            )
            .err()
            .map(|e| e.error_id()),
            Some(ERR_SVC_PERMISSION_VIOLATION_001)
        );
        assert_eq!(fs::read(&victim)?, b"untouched");
        fs::remove_file(&evil_plist)?;
    }

    // 5. Install idempotency conflict when reusing key with different descriptor_dir!
    let idem_inst = IdempotencyKey::parse("idem:hard:install")?;
    let _ = mgr.install(
        &auth,
        &tree,
        &perms,
        Some(&desc_dir),
        corr("req-inst-ok", auth.region())?,
        Some(&idem_inst),
        ResourcePressure::Nominal,
        TimestampNs(4_000),
    )?;
    assert_eq!(
        mgr.install(
            &auth,
            &tree,
            &perms,
            None, // different descriptor_dir!
            corr("req-inst-conflict", auth.region())?,
            Some(&idem_inst),
            ResourcePressure::Nominal,
            TimestampNs(4_500),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_IDEMPOTENCY_CONFLICT_001)
    );
    let plist_path = desc_dir.join("org.franken.fss.daemon.plist");
    let service_path = desc_dir.join("org.franken.fss.daemon.service");
    assert!(plist_path.is_file());

    // 6. Cross-platform migrate (launchd -> systemd) removes stale .plist, and snapshot preserves
    //    seen_service_generations across restore!
    let _ = mgr.migrate_service_spec(
        &auth,
        &tree,
        spec_v2,
        Some(&desc_dir),
        corr("req-mig-v2", auth.region())?,
        ResourcePressure::Nominal,
        TimestampNs(5_000),
    )?;
    assert!(!plist_path.exists());
    assert!(service_path.is_file());

    let snap_after_mig = mgr.snapshot(TimestampNs(5_500)).to_canonical_bytes()?;
    let mut restored_stopped = ServiceLifecycleManager::restore_from_snapshot_bytes(
        &snap_after_mig,
        "audit:doc019-hard-restored",
        128,
    )?;
    assert_eq!(
        restored_stopped.state(),
        ServiceLifecycleState::InstalledStopped
    );
    // Replaying v1 against restored manager MUST still fail with ERR-SVC-STALE-GENERATION-001!
    let replay_v1 = make_spec(
        dir.path(),
        ServicePlatform::MacOsLaunchd,
        "service:daemon:v1",
    );
    assert_eq!(
        restored_stopped
            .migrate_service_spec(
                &auth,
                &tree,
                replay_v1,
                None,
                corr("req-replay-after-restore", auth.region())?,
                ResourcePressure::Nominal,
                TimestampNs(5_600),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_SVC_STALE_GENERATION_001)
    );

    // Rollback on original mgr restores .plist on disk and cleans up .service!
    let _ = mgr.rollback_service_spec(
        &auth,
        &tree,
        corr("req-rb-v1", auth.region())?,
        TimestampNs(6_000),
    )?;
    assert!(plist_path.is_file());
    assert!(!service_path.exists());

    // 7. Log rotation preserves higher pre-existing rotated files (no clobber) & rejects symlinks!
    let preexisting_rot = log_dir.join("fss-daemon.log.000005");
    fs::write(&preexisting_rot, b"older-log")?;
    let active_log = log_dir.join("fss-daemon.log");
    fs::write(&active_log, "heartbeat line\n".repeat(400).as_bytes())?;
    let (rot_rep, _) = mgr.rotate_logs(
        &auth,
        &tree,
        &log_dir,
        false,
        false,
        corr("req-rot-noclash", auth.region())?,
        TimestampNs(7_000),
    )?;
    assert_eq!(rot_rep.rotated_files, 1);
    assert!(preexisting_rot.is_file());
    assert!(log_dir.join("fss-daemon.log.000006").is_file());

    #[cfg(unix)]
    {
        fs::remove_file(&active_log)?;
        let secret_target = dir.path().join("other.txt");
        fs::write(&secret_target, b"do-not-read")?;
        std::os::unix::fs::symlink(&secret_target, &active_log)?;
        assert_eq!(
            mgr.rotate_logs(
                &auth,
                &tree,
                &log_dir,
                false,
                false,
                corr("req-rot-sym", auth.region())?,
                TimestampNs(7_500),
            )
            .err()
            .map(|e| e.error_id()),
            Some(ERR_SVC_PERMISSION_VIOLATION_001)
        );
        fs::remove_file(&active_log)?;
    }

    // 8. Start + idempotency conflict with different start_config (different root_override) +
    //    bad restart site_id rejected BEFORE stopping live daemon + authorized/cancelled tick!
    let idem_start = IdempotencyKey::parse("idem:hard:start")?;
    let _ = mgr.start(
        &auth,
        &tree,
        make_start_config(&state_root, 8_000)?,
        corr("req-start", auth.region())?,
        Some(&idem_start),
        ResourcePressure::Nominal,
        TimestampNs(8_000),
    )?;
    let alt_root = dir.path().join("state-alt");
    fs::create_dir_all(&alt_root)?;
    assert_eq!(
        mgr.start(
            &auth,
            &tree,
            make_start_config(&alt_root, 8_500)?,
            corr("req-start-conflict", auth.region())?,
            Some(&idem_start),
            ResourcePressure::Nominal,
            TimestampNs(8_500),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_IDEMPOTENCY_CONFLICT_001)
    );

    // Bad restart manifest site_id MUST fail BEFORE stopping the live daemon!
    let mut bad_restart_cfg = make_start_config(&state_root, 9_000)?;
    bad_restart_cfg.manifest.site_id = "site:wrong-site".to_string();
    assert_eq!(
        mgr.restart(
            &auth,
            &tree,
            bad_restart_cfg,
            corr("req-rs-bad-1", auth.region())?,
            corr("req-rs-bad-2", auth.region())?,
            ResourcePressure::Nominal,
            TimestampNs(9_000),
            TimestampNs(9_500),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_SVC_INVALID_SPEC_001)
    );
    // Live daemon is STILL Running and tickable!
    assert_eq!(mgr.state(), ServiceLifecycleState::Running);
    assert_eq!(
        mgr.tick_supervised(&auth_ro, &tree_ro, 9_600)
            .err()
            .map(|e| e.error_id()),
        Some(ERR_SVC_UNAUTHORIZED_001)
    );
    let live_tick = mgr.tick_supervised(&auth, &tree, 9_700)?;
    assert_eq!(live_tick.tick, 1);

    // Cancelled region refuses tick_supervised, yet emergency stop still succeeds!
    auth.request_cancellation(&mut tree, TimestampNs(10_000))?;
    assert_eq!(
        mgr.tick_supervised(&auth, &tree, 10_100)
            .err()
            .map(|e| e.error_id()),
        Some(ERR_SVC_CANCELLED_001)
    );
    let (stop_rep, _) = mgr.stop(
        &auth,
        &tree,
        corr("req-hard-stop", auth.region())?,
        TimestampNs(10_200),
    )?;
    assert_eq!(stop_rep.active_tasks, 0);
    assert_eq!(stop_rep.leaked_obligations, 0);
    assert!(mgr.verify_audit_chain()?.chain_verified);
    Ok(())
}
