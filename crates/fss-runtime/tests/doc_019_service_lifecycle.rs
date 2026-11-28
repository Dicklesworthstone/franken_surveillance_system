#![forbid(unsafe_code)]
//! End-to-end deterministic qualification contract for `DOC-019` (`fss-x4a.5.19`):
//! Service and daemon lifecycle on every supported platform.

use std::collections::BTreeSet;

use fss_core::effect::ObligationState;
use fss_core::{
    BudgetDimension, BudgetVector, BudgetVectorSpec, EffectState, IdempotencyKey, KnowledgeState,
    OperationId, ProvenanceClass, ResourcePressure, RuntimeGrant, sha256,
};
use fss_runtime::service_lifecycle::{
    DrainSchedule, LogRotationPolicy, LogWriteBatch, SERVICE_CHECKPOINT_MAGIC,
    SERVICE_CHECKPOINT_VERSION_V1, ServiceCommandAuthority, ServiceDaemonController,
    ServiceInstallSpec, ServiceLifecycleError, ServicePlatform, ServiceResourceLimits,
    ServiceState, ServiceUserPolicy, StagedSpoolObject, parse_service_install_spec_json,
    render_platform_unit, validate_no_secret_leak,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASIS_DIGEST_V1: &str =
    "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const BASIS_DIGEST_V2: &str =
    "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const ROOT_ANCHOR_V1: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BIN_DIGEST_V1: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const CFG_DIGEST_V1: &str =
    "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const CFG_DIGEST_V2: &str =
    "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

fn full_grants() -> BTreeSet<RuntimeGrant> {
    [
        RuntimeGrant::ObserveStatus,
        RuntimeGrant::AgentCancel,
        RuntimeGrant::RepairPrepare,
        RuntimeGrant::RepairCommit,
        RuntimeGrant::LedgerAppend,
        RuntimeGrant::ObjectStage,
        RuntimeGrant::ObjectPublish,
    ]
    .into_iter()
    .collect()
}

fn generous_budget() -> Result<BudgetVector, Box<dyn std::error::Error>> {
    Ok(BudgetVector::new(BudgetVectorSpec {
        latency_ms: 120_000,
        tokens: 0,
        bytes: 16 * 1024 * 1024,
        model_calls: 0,
        cpu_millis: 60_000,
        accelerator_millis: 0,
        energy_millijoules: 0,
        network_bytes: 0,
        storage_operations: 500,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    })?)
}

fn tight_budget() -> Result<BudgetVector, Box<dyn std::error::Error>> {
    Ok(BudgetVector::new(BudgetVectorSpec {
        latency_ms: 5_000,
        tokens: 0,
        bytes: 40_000,
        model_calls: 0,
        cpu_millis: 60,
        accelerator_millis: 0,
        energy_millijoules: 0,
        network_bytes: 0,
        storage_operations: 4,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    })?)
}

fn make_auth(
    step_tag: &str,
    now_ns: u64,
    config_generation: u64,
    basis: &str,
    grants: BTreeSet<RuntimeGrant>,
) -> Result<ServiceCommandAuthority, Box<dyn std::error::Error>> {
    Ok(ServiceCommandAuthority {
        principal: "operator-site-01".to_owned(),
        trace_id: format!("trace-doc019-{step_tag}"),
        operation_id: OperationId::parse(format!("op-doc019-{step_tag}"))?,
        idempotency_key: IdempotencyKey::parse(format!("idem-doc019-{step_tag}"))?,
        grants,
        expected_contract_basis_digest: basis.to_owned(),
        expected_config_generation: config_generation,
        now_ns,
    })
}

fn make_spec(platform: ServicePlatform, instance_id: &str, config_gen: u64) -> ServiceInstallSpec {
    let is_win = matches!(platform, ServicePlatform::WindowsService);
    let user_policy = if is_win {
        ServiceUserPolicy::hardened_windows_default()
    } else {
        ServiceUserPolicy::hardened_posix_default()
    };
    let mut log_rotation = LogRotationPolicy::reference_default();
    if is_win {
        log_rotation.log_dir = "C:\\ProgramData\\FSS\\logs".to_owned();
    }
    ServiceInstallSpec {
        instance_id: instance_id.to_owned(),
        platform,
        binary_path: if is_win {
            "C:\\Program Files\\FSS\\fss.exe".to_owned()
        } else {
            "/usr/local/bin/fss".to_owned()
        },
        binary_digest: BIN_DIGEST_V1.to_owned(),
        state_dir: if is_win {
            "C:\\ProgramData\\FSS\\state".to_owned()
        } else {
            "/var/lib/fss".to_owned()
        },
        config_path: if is_win {
            "C:\\ProgramData\\FSS\\site.toml".to_owned()
        } else {
            "/etc/fss/site.toml".to_owned()
        },
        config_digest: if config_gen == 1 {
            CFG_DIGEST_V1.to_owned()
        } else {
            CFG_DIGEST_V2.to_owned()
        },
        app_generation: format!("gen-fss-0.1.0-c{config_gen}"),
        policy_generation: 5,
        config_generation: config_gen,
        contract_basis_digest: if config_gen == 1 {
            BASIS_DIGEST_V1.to_owned()
        } else {
            BASIS_DIGEST_V2.to_owned()
        },
        initial_published_root_digest: ROOT_ANCHOR_V1.to_owned(),
        user_policy,
        resource_limits: ServiceResourceLimits::reference_default(),
        log_rotation,
        workers: vec![
            "ingest-supervisor".to_owned(),
            "ledger-committer".to_owned(),
            "projection-builder".to_owned(),
            "health-monitor".to_owned(),
        ],
        lease_ttl_ns: 60_000_000_000,
        allow_lab_tainted_artifacts: false,
    }
}

fn clean_drain_schedule() -> DrainSchedule {
    DrainSchedule {
        cooperative_workers: vec![
            "ingest-supervisor".to_owned(),
            "ledger-committer".to_owned(),
            "projection-builder".to_owned(),
            "health-monitor".to_owned(),
        ],
        elapsed_drain_ns: 2_500_000_000,
        indeterminate_reconciliation_note: None,
    }
}

#[test]
fn doc_019_cross_platform_lifecycle_foreground_rotation_and_migration() -> Test {
    // 1. Validate deterministic hardened descriptor rendering across ALL 5 supported platforms.
    let platforms = [
        (
            ServicePlatform::LinuxSystemd,
            "NoNewPrivileges=yes",
            "KillSignal=SIGTERM",
        ),
        (
            ServicePlatform::MacOsLaunchd,
            "<key>ExitTimeOut</key>",
            "<key>HardResourceLimits</key>",
        ),
        (
            ServicePlatform::WindowsService,
            "NT SERVICE\\\\fss-daemon",
            "job_object_memory_limit_bytes",
        ),
        (
            ServicePlatform::SupervisedForeground,
            "mode=supervised_foreground",
            "--foreground-supervised",
        ),
        (
            ServicePlatform::ContainerInit,
            "mode=container_init",
            "stop_signal=SIGTERM",
        ),
    ];
    for (plat, must_a, must_b) in &platforms {
        let spec = make_spec(plat.clone(), "fss-site-home-01", 1);
        let unit1 = render_platform_unit(&spec)?;
        let unit2 = render_platform_unit(&spec)?;
        assert_eq!(unit1.content_digest, unit2.content_digest);
        assert!(!unit1.host_activation_performed);
        assert!(
            unit1.content.contains(must_a),
            "missing {must_a} in {}",
            plat.as_str()
        );
        assert!(
            unit1.content.contains(must_b),
            "missing {must_b} in {}",
            plat.as_str()
        );
        validate_no_secret_leak("unit_check", &unit1.content)?;
    }

    // 2. Full lifecycle on LinuxSystemd: install -> start -> status -> rotate_logs -> restart -> stop -> migrate -> foreground -> stop -> uninstall.
    let mut ctrl = ServiceDaemonController::new(generous_budget()?);
    let spec_v1 = make_spec(ServicePlatform::LinuxSystemd, "fss-site-home-01", 1);

    let (install_r, unit) = ctrl.install(
        &make_auth(
            "install-v1",
            1_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants(),
        )?,
        spec_v1.clone(),
    )?;
    assert_eq!(install_r.previous_state, ServiceState::NotInstalled);
    assert_eq!(install_r.new_state, ServiceState::InstalledStopped);
    assert_eq!(install_r.knowledge_state, KnowledgeState::Known);
    assert_eq!(install_r.provenance_class, ProvenanceClass::Policy);
    assert_eq!(install_r.effect_state, EffectState::Verified);
    assert_eq!(install_r.obligation_state, ObligationState::Verified);
    assert_eq!(install_r.published_root_digest, ROOT_ANCHOR_V1);
    assert!(!unit.host_activation_performed);

    // Start background daemon.
    let start_r = ctrl.start(&make_auth(
        "start-1",
        2_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    assert_eq!(start_r.new_state, ServiceState::Running);
    let fence_1 = start_r.lease_fence.ok_or("active fence")?;
    assert!(fence_1 >= 1);
    ctrl.verify_active_fence(fence_1, 3_000_000_000)?;

    // Read-only status check with ONLY ObserveStatus grant.
    let read_only_grants: BTreeSet<RuntimeGrant> =
        [RuntimeGrant::ObserveStatus].into_iter().collect();
    let st = ctrl.status(&make_auth(
        "status-1",
        3_000_000_000,
        1,
        BASIS_DIGEST_V1,
        read_only_grants,
    )?)?;
    assert_eq!(st.state, ServiceState::Running);
    assert_eq!(st.knowledge_state, KnowledgeState::Known);
    assert_eq!(st.active_lease_fence, Some(fence_1));
    assert_eq!(st.active_workers.len(), 4);
    assert_eq!(st.leaked_obligations_count, 0);

    // Bounded log rotation under heavy write volume (300 MiB > 160 MiB cap).
    let (rot_r, rot_state) = ctrl.rotate_logs(
        &make_auth("rot-1", 4_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        &LogWriteBatch {
            appended_bytes: 300 * 1024 * 1024,
            sample_lines: vec![
                "level=info event=ingest_segment_published root=sha256:aaaa".to_owned(),
                "level=info event=health_ok pressure=nominal".to_owned(),
            ],
        },
    )?;
    assert_eq!(rot_r.effect_state, EffectState::Verified);
    assert!(rot_state.rotations_completed >= 18);
    assert!(rot_state.files_pruned_total >= 10);
    assert!(
        rot_state.total_disk_bytes <= spec_v1.log_rotation.max_total_disk_bytes,
        "log disk {} exceeded cap {}",
        rot_state.total_disk_bytes,
        spec_v1.log_rotation.max_total_disk_bytes
    );
    assert!(rot_state.rotated_file_sizes.len() <= spec_v1.log_rotation.max_rotated_files as usize);

    // Bounded restart: cleanly drains, obtains QuiescenceProof, acquires strictly higher fence!
    let restart_r = ctrl.restart(
        &make_auth(
            "restart-1",
            5_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants(),
        )?,
        &clean_drain_schedule(),
    )?;
    assert_eq!(restart_r.new_state, ServiceState::Running);
    assert!(restart_r.quiescence_proof_digest.is_some());
    assert_eq!(restart_r.leaked_obligations_count, 0);
    let fence_2 = restart_r.lease_fence.ok_or("new fence")?;
    assert!(
        fence_2 > fence_1,
        "monotone fence must advance across restart"
    );
    assert!(
        ctrl.verify_active_fence(fence_1, 8_000_000_000).is_err(),
        "old fence 1 must be permanently stale"
    );
    ctrl.verify_active_fence(fence_2, 8_000_000_000)?;

    // Clean region-aware stop -> InstalledStopped with QuiescenceProof.
    let stop_r = ctrl.stop(
        &make_auth("stop-1", 10_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        &clean_drain_schedule(),
    )?;
    assert_eq!(stop_r.new_state, ServiceState::InstalledStopped);
    assert_eq!(stop_r.obligation_state, ObligationState::Cancelled);
    assert!(stop_r.quiescence_proof_digest.is_some());
    assert_eq!(stop_r.leaked_obligations_count, 0);
    assert!(!stop_r.reconciliation_required);

    // Forward config generation migration (gen 1 -> gen 2, basis v1 -> basis v2).
    let spec_v2 = make_spec(ServicePlatform::SupervisedForeground, "fss-site-home-01", 2);
    let (mig_r, mig_unit) = ctrl.migrate_config_generation(
        &make_auth("mig-v2", 15_000_000_000, 2, BASIS_DIGEST_V2, full_grants())?,
        spec_v2,
    )?;
    assert_eq!(mig_r.config_generation, 2);
    assert_eq!(mig_r.published_root_digest, ROOT_ANCHOR_V1);
    assert!(mig_unit.content.contains("--config-generation 2"));

    // Supervised foreground start on gen 2!
    let fg_r = ctrl.start_supervised_foreground(&make_auth(
        "fg-start",
        16_000_000_000,
        2,
        BASIS_DIGEST_V2,
        full_grants(),
    )?)?;
    assert_eq!(fg_r.new_state, ServiceState::SupervisedForegroundRunning);
    let fence_3 = fg_r.lease_fence.ok_or("foreground fence")?;
    assert!(fence_3 > fence_2);

    // Clean stop + clean uninstall.
    let fg_stop = ctrl.stop(
        &make_auth("fg-stop", 20_000_000_000, 2, BASIS_DIGEST_V2, full_grants())?,
        &clean_drain_schedule(),
    )?;
    assert_eq!(fg_stop.new_state, ServiceState::InstalledStopped);
    assert!(fg_stop.quiescence_proof_digest.is_some());

    let uninst = ctrl.uninstall(&make_auth(
        "uninstall-1",
        25_000_000_000,
        2,
        BASIS_DIGEST_V2,
        full_grants(),
    )?)?;
    assert_eq!(uninst.new_state, ServiceState::Uninstalled);
    assert_eq!(uninst.leaked_obligations_count, 0);

    let audit = ctrl.audit()?;
    assert_eq!(audit.leaked_obligations_count, 0);
    assert_eq!(audit.indeterminate_without_note_count, 0);
    assert!(audit.zero_secret_leak_verified);
    assert!(!audit.host_activation_performed);

    println!(
        "CAPLOG {{\"step\":\"doc_019_cross_platform_lifecycle_foreground_rotation_and_migration\",\"verdict\":\"pass\",\"seed\":1901,\"digest\":\"{}\",\"expected\":{{\"platforms\":5,\"final_state\":\"uninstalled\",\"leaked_obligations\":0,\"config_generation\":2}},\"observed\":{{\"platforms\":5,\"final_state\":\"{}\",\"leaked_obligations\":{},\"config_generation\":{}}}}}",
        audit.audit_digest,
        audit.state.as_str(),
        audit.leaked_obligations_count,
        audit.config_generation,
    );
    Ok(())
}

#[test]
fn doc_019_all_security_fault_crash_indeterminate_and_pressure_families() -> Test {
    let mut ctrl = ServiceDaemonController::new(generous_budget()?);

    // F1: Unsupported platform fails closed with actionable guidance.
    let mut bad_plat = make_spec(
        ServicePlatform::Unsupported {
            platform_label: "plan9_rc".to_owned(),
        },
        "fss-site-fault",
        1,
    );
    assert!(matches!(
        ctrl.install(
            &make_auth("f1", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            bad_plat.clone(),
        ),
        Err(ServiceLifecycleError::UnsupportedPlatform { .. })
    ));

    // F2: Root / UID 0 / permissive umask / world-readable mode / ambient env secret refused.
    bad_plat.platform = ServicePlatform::LinuxSystemd;
    let mut root_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    root_spec.user_policy.service_user = "root".to_owned();
    assert!(matches!(
        ctrl.install(
            &make_auth("f2a", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            root_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut uid0_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    uid0_spec.user_policy.uid = 0;
    assert!(matches!(
        ctrl.install(
            &make_auth("f2b", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            uid0_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut umask_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    umask_spec.user_policy.umask_octal = 0o022;
    assert!(matches!(
        ctrl.install(
            &make_auth("f2c", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            umask_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut env_secret_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    env_secret_spec.user_policy.allow_ambient_secrets_in_env = true;
    assert!(matches!(
        ctrl.install(
            &make_auth("f2d", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            env_secret_spec
        ),
        Err(ServiceLifecycleError::SecretLeakRefused { .. })
    ));

    // F3: Shell injection / POSIX space injection / traversal / "latest" / INV-032 lab taint / direct secret render refused.
    let mut inj_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    inj_spec.state_dir = "/var/lib/fss;rm -rf /".to_owned();
    assert!(matches!(
        ctrl.install(
            &make_auth("f3a", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            inj_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut space_inj_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    space_inj_spec.state_dir = "/var/lib/fss /etc/shadow".to_owned();
    assert!(matches!(
        render_platform_unit(&space_inj_spec),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut space_user_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    space_user_spec.user_policy.service_user = "fss-daemon extra".to_owned();
    assert!(matches!(
        render_platform_unit(&space_user_spec),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut empty_win_acct = make_spec(ServicePlatform::WindowsService, "fss-site-fault", 1);
    empty_win_acct.user_policy.service_user = "NT SERVICE\\".to_owned();
    assert!(matches!(
        render_platform_unit(&empty_win_acct),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut direct_secret_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    direct_secret_spec.config_path = "/etc/fss/password=leaked".to_owned();
    assert!(matches!(
        render_platform_unit(&direct_secret_spec),
        Err(ServiceLifecycleError::SecretLeakRefused { .. })
    ));

    let mut trav_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    trav_spec.config_path = "/etc/fss/../shadow".to_owned();
    assert!(matches!(
        ctrl.install(
            &make_auth("f3b", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            trav_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut latest_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    latest_spec.app_generation = "latest".to_owned();
    assert!(matches!(
        ctrl.install(
            &make_auth("f3c", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            latest_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    let mut lab_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    lab_spec.allow_lab_tainted_artifacts = true;
    assert!(matches!(
        ctrl.install(
            &make_auth("f3d", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            lab_spec
        ),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    // Strict JSON parser refuses unknown fields and round-trips hardened spec.
    let valid_json = format!(
        "{{\"schema\":\"fss.service_lifecycle_spec.v1\",\"instance_id\":\"fss-site-json\",\"platform\":\"linux_systemd\",\"binary_path\":\"/usr/local/bin/fss\",\"binary_digest\":\"{BIN_DIGEST_V1}\",\"state_dir\":\"/var/lib/fss\",\"config_path\":\"/etc/fss/site.toml\",\"config_digest\":\"{CFG_DIGEST_V1}\",\"app_generation\":\"gen-fss-0.1.0-c1\",\"policy_generation\":5,\"config_generation\":1,\"contract_basis_digest\":\"{BASIS_DIGEST_V1}\",\"initial_published_root_digest\":\"{ROOT_ANCHOR_V1}\",\"workers\":[\"ingest-supervisor\"]}}"
    );
    let parsed_spec = parse_service_install_spec_json(valid_json.as_bytes())?;
    assert_eq!(parsed_spec.instance_id, "fss-site-json");
    assert!(matches!(
        parse_service_install_spec_json(b"{\"unknown_key\":true}"),
        Err(ServiceLifecycleError::InvalidSpec { .. })
    ));

    // F4: Unauthorized caller refused with exact required grant named.
    let spec_v1 = make_spec(ServicePlatform::LinuxSystemd, "fss-site-fault", 1);
    let no_grants = BTreeSet::new();
    assert!(matches!(
        ctrl.install(
            &make_auth("f4", 1_000_000_000, 1, BASIS_DIGEST_V1, no_grants)?,
            spec_v1.clone(),
        ),
        Err(ServiceLifecycleError::Unauthorized {
            required_grant: RuntimeGrant::RepairPrepare,
            ..
        })
    ));

    // Install cleanly now to test runtime fault families.
    let (inst1, _) = ctrl.install(
        &make_auth("inst-ok", 2_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        spec_v1.clone(),
    )?;

    // F5: Exact duplicate idempotency replay succeeds with same digest; conflicting payload refused!
    let (inst_replay, _) = ctrl.install(
        &make_auth("inst-ok", 2_500_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        spec_v1.clone(),
    )?;
    assert!(inst_replay.replayed_idempotently);
    assert_eq!(inst_replay.receipt_digest, inst1.receipt_digest);

    let mut diff_spec = spec_v1.clone();
    diff_spec.resource_limits.max_open_fds = 2_048;
    assert!(matches!(
        ctrl.install(
            &make_auth("inst-ok", 2_600_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            diff_spec
        ),
        Err(ServiceLifecycleError::IdempotencyConflict { .. })
    ));

    // F6: Stale ContractBasis & generation mismatch refused fail-closed.
    assert!(matches!(
        ctrl.start(&make_auth(
            "f6a",
            3_000_000_000,
            1,
            BASIS_DIGEST_V2,
            full_grants()
        )?),
        Err(ServiceLifecycleError::StaleContractBasis { .. })
    ));
    assert!(matches!(
        ctrl.start(&make_auth(
            "f6b",
            3_000_000_000,
            99,
            BASIS_DIGEST_V1,
            full_grants()
        )?),
        Err(ServiceLifecycleError::GenerationMismatch { .. })
    ));

    // F7: Split-brain dual-daemon start refused by exclusive LeaseRegistry!
    let st1 = ctrl.start(&make_auth(
        "f7-start-1",
        4_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    let fence_live = st1.lease_fence.ok_or("fence")?;
    assert!(matches!(
        ctrl.start(&make_auth(
            "f7-start-2",
            4_500_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants()
        )?),
        Err(ServiceLifecycleError::LeaseConflict { .. })
    ));

    // Cannot uninstall while active (prevents orphan work).
    assert!(matches!(
        ctrl.uninstall(&make_auth(
            "f7-uninst",
            4_600_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants()
        )?),
        Err(ServiceLifecycleError::IllegalStateTransition { .. })
    ));

    // F8: Non-cooperative drain timeout -> HONEST Indeterminate + INV-006 note + zombie fence revoked!
    let hung_stop = ctrl.stop(
        &make_auth("f8-hung", 5_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        &DrainSchedule {
            cooperative_workers: vec![
                "ingest-supervisor".to_owned(),
                "projection-builder".to_owned(),
            ],
            elapsed_drain_ns: 20_000_000_000, // > 15s drain_timeout_ns
            indeterminate_reconciliation_note: None,
        },
    )?;
    assert_eq!(
        hung_stop.new_state,
        ServiceState::IndeterminateReconciliationRequired
    );
    assert_eq!(hung_stop.knowledge_state, KnowledgeState::Indeterminate);
    assert_eq!(hung_stop.effect_state, EffectState::Indeterminate);
    assert_eq!(hung_stop.obligation_state, ObligationState::Indeterminate);
    assert!(hung_stop.reconciliation_required);
    assert_eq!(
        hung_stop.stranded_workers,
        vec!["ledger-committer".to_owned(), "health-monitor".to_owned()]
    );
    // Zombie fence MUST be immediately revoked!
    assert!(
        ctrl.verify_active_fence(fence_live, 26_000_000_000)
            .is_err(),
        "revoked zombie fence must fail check_fence"
    );
    // Blind start refused until reconciled!
    assert!(matches!(
        ctrl.start(&make_auth(
            "f8-blind-start",
            27_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants()
        )?),
        Err(ServiceLifecycleError::IllegalStateTransition { .. })
    ));

    // Reconcile cleanly via crash_recover.
    let rec1 = ctrl.crash_recover(&make_auth(
        "f8-rec",
        28_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    assert_eq!(rec1.new_state, ServiceState::InstalledStopped);
    assert_eq!(rec1.published_root_digest, ROOT_ANCHOR_V1);

    // F9: Dirty host crash mid-publication -> uncommitted staged objects quarantined, root-last preserved!
    let s2 = ctrl.start(&make_auth(
        "f9-start",
        30_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    let crashed_fence = s2.lease_fence.ok_or("fence")?;
    ctrl.record_dirty_crash(
        vec![
            StagedSpoolObject {
                object_id: "stage-seg-991".to_owned(),
                object_digest:
                    "sha256:9999999999999999999999999999999999999999999999999999999999999999"
                        .to_owned(),
                byte_len: 4_194_304,
            },
            StagedSpoolObject {
                object_id: "stage-seg-992".to_owned(),
                object_digest:
                    "sha256:8888888888888888888888888888888888888888888888888888888888888888"
                        .to_owned(),
                byte_len: 2_097_152,
            },
        ],
        35_000_000_000,
    )?;
    assert_eq!(ctrl.state(), ServiceState::CrashRecoveryPending);
    // Blind start refused while crash recovery pending!
    assert!(matches!(
        ctrl.start(&make_auth(
            "f9-blind",
            36_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants()
        )?),
        Err(ServiceLifecycleError::IllegalStateTransition { .. })
    ));
    let rec2 = ctrl.crash_recover(&make_auth(
        "f9-recover",
        37_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    assert_eq!(rec2.quarantined_staged_objects, 2);
    assert_eq!(rec2.published_root_digest, ROOT_ANCHOR_V1);
    assert_eq!(rec2.new_state, ServiceState::InstalledStopped);
    assert!(
        ctrl.verify_active_fence(crashed_fence, 38_000_000_000)
            .is_err(),
        "crashed process lease fence must be permanently revoked"
    );

    // F10: Secret-bearing log line refused fail-closed without mutating log state.
    assert!(matches!(
        ctrl.rotate_logs(
            &make_auth(
                "f10-secret",
                39_000_000_000,
                1,
                BASIS_DIGEST_V1,
                full_grants(),
            )?,
            &LogWriteBatch {
                appended_bytes: 1_048_576,
                sample_lines: vec!["debug header Authorization: Bearer super_raw_val".to_owned()],
            },
        ),
        Err(ServiceLifecycleError::SecretLeakRefused { .. })
    ));

    // Extreme u64::MAX log append completes in O(1) bounded time and never exceeds max_total_disk_bytes.
    let (_, extreme_rot) = ctrl.rotate_logs(
        &make_auth(
            "f10-extreme-rot",
            39_500_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants(),
        )?,
        &LogWriteBatch {
            appended_bytes: u64::MAX,
            sample_lines: vec!["level=info event=bounded_extreme_rotation".to_owned()],
        },
    )?;
    assert!(extreme_rot.total_disk_bytes <= spec_v1.log_rotation.max_total_disk_bytes);
    assert!(
        extreme_rot.rotated_file_sizes.len() <= spec_v1.log_rotation.max_rotated_files as usize
    );
    assert!(extreme_rot.rotations_completed > 1_000_000);

    // F11: Restart burst limit enforced (prevents restart storm).
    let mut burst_spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-burst", 1);
    burst_spec.resource_limits.max_restart_burst = 2;
    let mut burst_ctrl = ServiceDaemonController::new(generous_budget()?);
    burst_ctrl.install(
        &make_auth("b-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        burst_spec,
    )?;
    burst_ctrl.start(&make_auth(
        "b-s0",
        2_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    burst_ctrl.restart(
        &make_auth("b-r1", 3_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        &clean_drain_schedule(),
    )?;
    burst_ctrl.restart(
        &make_auth("b-r2", 8_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        &clean_drain_schedule(),
    )?;
    assert!(matches!(
        burst_ctrl.restart(
            &make_auth("b-r3", 12_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            &clean_drain_schedule(),
        ),
        Err(ServiceLifecycleError::RestartBurstExceeded {
            recent_restarts: 2,
            max_restart_burst: 2,
            ..
        })
    ));

    // F12: Config generation downgrade refused fail-closed!
    assert!(matches!(
        ctrl.migrate_config_generation(
            &make_auth(
                "f12-down",
                40_000_000_000,
                1,
                BASIS_DIGEST_V1,
                full_grants()
            )?,
            spec_v1.clone(),
        ),
        Err(ServiceLifecycleError::GenerationMismatch { .. })
    ));

    // F13: Resource pressure escalation + explicit BudgetExhausted refusal under tight budget!
    let mut tight_ctrl = ServiceDaemonController::new(tight_budget()?);
    let (tight_inst, _) = tight_ctrl.install(
        &make_auth("t-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        make_spec(ServicePlatform::LinuxSystemd, "fss-site-tight", 1),
    )?;
    assert!(matches!(
        tight_inst.resource_pressure,
        ResourcePressure::Elevated | ResourcePressure::Constrained | ResourcePressure::Critical
    ));
    assert!(matches!(
        tight_ctrl.start(&make_auth(
            "t-start",
            2_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants(),
        )?),
        Err(ServiceLifecycleError::BudgetExhausted {
            dimension: BudgetDimension::CpuMillis,
            ..
        })
    ));

    let audit = ctrl.audit()?;
    assert_eq!(audit.total_quarantined_staged_objects, 2);
    assert_eq!(audit.leaked_obligations_count, 0);
    assert!(audit.zero_secret_leak_verified);

    println!(
        "CAPLOG {{\"step\":\"doc_019_all_security_fault_crash_indeterminate_and_pressure_families\",\"verdict\":\"pass\",\"seed\":1902,\"digest\":\"{}\",\"expected\":{{\"fault_families_proven\":13,\"quarantined_staged\":2,\"leaked_obligations\":0}},\"observed\":{{\"fault_families_proven\":13,\"quarantined_staged\":{},\"leaked_obligations\":{}}}}}",
        audit.audit_digest, audit.total_quarantined_staged_objects, audit.leaked_obligations_count,
    );
    Ok(())
}

#[test]
fn doc_019_svlc_checkpoint_determinism_and_tamper_refusal() -> Test {
    let mut c1 = ServiceDaemonController::new(generous_budget()?);
    let mut c2 = ServiceDaemonController::new(generous_budget()?);
    let spec = make_spec(ServicePlatform::ContainerInit, "fss-site-ckpt-01", 1);

    for ctrl in [&mut c1, &mut c2] {
        ctrl.install(
            &make_auth("ck-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            spec.clone(),
        )?;
        ctrl.start(&make_auth(
            "ck-start",
            2_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants(),
        )?)?;
        ctrl.rotate_logs(
            &make_auth("ck-rot", 3_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            &LogWriteBatch {
                appended_bytes: 20 * 1024 * 1024,
                sample_lines: vec!["level=info msg=clean_checkpoint_line".to_owned()],
            },
        )?;
        // Same idempotency_key, byte count, and line count but different line text must refuse!
        assert!(matches!(
            ctrl.rotate_logs(
                &make_auth("ck-rot", 3_100_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
                &LogWriteBatch {
                    appended_bytes: 20 * 1024 * 1024,
                    sample_lines: vec!["level=warn msg=conflicting_log_payload".to_owned()],
                },
            ),
            Err(ServiceLifecycleError::IdempotencyConflict { .. })
        ));
        ctrl.stop(
            &make_auth("ck-stop", 4_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
            &clean_drain_schedule(),
        )?;
    }

    let bytes1 = c1.encode_checkpoint()?;
    let bytes2 = c2.encode_checkpoint()?;
    assert_eq!(bytes1, bytes2, "checkpoint bytes must be byte-identical");
    assert_eq!(&bytes1[0..4], &SERVICE_CHECKPOINT_MAGIC);
    assert_eq!(
        u16::from_be_bytes([bytes1[4], bytes1[5]]),
        SERVICE_CHECKPOINT_VERSION_V1
    );

    let decoded = ServiceDaemonController::decode_checkpoint(&bytes1)?;
    assert_eq!(decoded.instance_id, "fss-site-ckpt-01");
    assert_eq!(decoded.state, ServiceState::InstalledStopped);
    assert_eq!(decoded.config_generation, 1);
    assert_eq!(decoded.published_root_digest, ROOT_ANCHOR_V1);
    assert_eq!(decoded.last_lease_fence, 1);
    assert_eq!(decoded.rotations_completed, 1);

    // Tampered payload byte refused by SHA-256 tag.
    let mut tampered = bytes1.clone();
    tampered[12] ^= 0xFF;
    assert!(matches!(
        ServiceDaemonController::decode_checkpoint(&tampered),
        Err(ServiceLifecycleError::CheckpointCorrupt { .. })
    ));

    // Wrong magic refused.
    let mut bad_magic = bytes1.clone();
    bad_magic[0] = b'X';
    assert!(matches!(
        ServiceDaemonController::decode_checkpoint(&bad_magic),
        Err(ServiceLifecycleError::CheckpointCorrupt { .. })
    ));

    // Unsupported version refused.
    let mut bad_ver = bytes1.clone();
    bad_ver[4] = 0;
    bad_ver[5] = 99;
    assert!(matches!(
        ServiceDaemonController::decode_checkpoint(&bad_ver),
        Err(ServiceLifecycleError::CheckpointCorrupt { .. })
    ));

    // Unknown platform_tag even with recomputed valid SHA-256 must fail closed!
    let mut bad_platform = bytes1.clone();
    let payload_len = bad_platform.len() - 32;
    bad_platform[6] = 99;
    let forged = sha256(&bad_platform[..payload_len]);
    bad_platform[payload_len..].copy_from_slice(&forged);
    assert!(matches!(
        ServiceDaemonController::decode_checkpoint(&bad_platform),
        Err(ServiceLifecycleError::CheckpointCorrupt { .. })
    ));

    // Crafted config_generation == 0 even with recomputed valid SHA-256 must fail closed!
    // Header layout: 8 fixed + (4 + instance_id.len()) + (4 + spec_digest.len()) -> 8-byte config_generation.
    let mut bad_gen = bytes1.clone();
    let gen_offset = 8 + 4 + decoded.instance_id.len() + 4 + decoded.spec_digest.len();
    bad_gen[gen_offset..gen_offset + 8].copy_from_slice(&0u64.to_be_bytes());
    let forged_gen = sha256(&bad_gen[..payload_len]);
    bad_gen[payload_len..].copy_from_slice(&forged_gen);
    assert!(matches!(
        ServiceDaemonController::decode_checkpoint(&bad_gen),
        Err(ServiceLifecycleError::CheckpointCorrupt { .. })
    ));

    // Truncated input refused.
    assert!(matches!(
        ServiceDaemonController::decode_checkpoint(&bytes1[..16]),
        Err(ServiceLifecycleError::CheckpointCorrupt { .. })
    ));

    // Direct Rust callers supplying secret-bearing or oversized Unsupported platform labels
    // must fail closed without echoing secret material or unbounded text.
    let mut secret_plat = make_spec(
        ServicePlatform::Unsupported {
            platform_label: "Bearer sk_live_9876543210abcdef".to_owned(),
        },
        "fss-site-ckpt-02",
        1,
    );
    let secret_err = fss_runtime::service_lifecycle::validate_install_spec(&secret_plat);
    assert!(matches!(
        secret_err,
        Err(ServiceLifecycleError::SecretLeakRefused { .. })
    ));
    if let Err(err) = secret_err {
        assert!(!err.to_string().contains("sk_live_"));
    }
    secret_plat.platform = ServicePlatform::Unsupported {
        platform_label: "x".repeat(120),
    };
    assert!(matches!(
        fss_runtime::service_lifecycle::validate_install_spec(&secret_plat),
        Err(ServiceLifecycleError::UnsupportedPlatform { ref platform, .. })
            if platform == "<redacted-platform-label>"
    ));

    let audit = c1.audit()?;
    println!(
        "CAPLOG {{\"step\":\"doc_019_svlc_checkpoint_determinism_and_tamper_refusal\",\"verdict\":\"pass\",\"seed\":1903,\"digest\":\"{}\",\"expected\":{{\"checkpoint_parity\":true,\"tamper_checks_passed\":5,\"state\":\"installed_stopped\"}},\"observed\":{{\"checkpoint_parity\":true,\"tamper_checks_passed\":5,\"state\":\"{}\"}}}}",
        audit.audit_digest,
        decoded.state.as_str(),
    );
    Ok(())
}

#[test]
fn doc_019_refused_lifecycle_commands_preserve_state_leases_and_budget() -> Test {
    // 1. Invalid dot/traversal identifiers must fail spec validation.
    for bad_id in [".", "..", ".hidden", "site..escape"] {
        let spec = make_spec(ServicePlatform::LinuxSystemd, bad_id, 1);
        assert!(
            matches!(
                fss_runtime::service_lifecycle::validate_install_spec(&spec),
                Err(ServiceLifecycleError::InvalidSpec { ref field, .. }) if field == "instance_id"
            ),
            "identifier '{bad_id}' must be refused"
        );
    }

    // 2. Invalid stop drain schedules (unknown worker, duplicate worker, blank note, secret note)
    //    must refuse BEFORE transitioning to Draining or discarding the active runtime instance.
    let mut ctrl = ServiceDaemonController::new(generous_budget()?);
    let spec = make_spec(ServicePlatform::LinuxSystemd, "fss-site-atomic", 1);
    ctrl.install(
        &make_auth("at-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        spec,
    )?;
    let started = ctrl.start(&make_auth(
        "at-start",
        2_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    let fence = started.lease_fence.ok_or("active fence")?;

    let invalid_schedules = [
        (
            "at-stop-unknown",
            DrainSchedule {
                cooperative_workers: vec!["nonexistent-worker".to_owned()],
                elapsed_drain_ns: 1_000,
                indeterminate_reconciliation_note: None,
            },
        ),
        (
            "at-stop-dup",
            DrainSchedule {
                cooperative_workers: vec![
                    "ingest-supervisor".to_owned(),
                    "ingest-supervisor".to_owned(),
                ],
                elapsed_drain_ns: 1_000,
                indeterminate_reconciliation_note: None,
            },
        ),
        (
            "at-stop-blank-note",
            DrainSchedule {
                cooperative_workers: vec!["ingest-supervisor".to_owned()],
                elapsed_drain_ns: 20_000_000_000,
                indeterminate_reconciliation_note: Some("   ".to_owned()),
            },
        ),
    ];
    for (tag, schedule) in invalid_schedules {
        assert!(matches!(
            ctrl.stop(
                &make_auth(tag, 3_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
                &schedule,
            ),
            Err(ServiceLifecycleError::InvalidSpec { .. })
        ));
        assert_eq!(
            ctrl.state(),
            ServiceState::Running,
            "{tag} must not brick controller into Draining"
        );
        ctrl.verify_active_fence(fence, 3_000_000_000)?;
    }

    assert!(matches!(
        ctrl.stop(
            &make_auth(
                "at-stop-secret-note",
                3_000_000_000,
                1,
                BASIS_DIGEST_V1,
                full_grants(),
            )?,
            &DrainSchedule {
                cooperative_workers: vec!["ingest-supervisor".to_owned()],
                elapsed_drain_ns: 20_000_000_000,
                indeterminate_reconciliation_note: Some(
                    "Authorization: Bearer sk_live_1234567890abcdef".to_owned()
                ),
            },
        ),
        Err(ServiceLifecycleError::SecretLeakRefused { .. })
    ));
    assert_eq!(ctrl.state(), ServiceState::Running);

    // A clean stop still succeeds after all refused attempts.
    let stopped = ctrl.stop(
        &make_auth(
            "at-stop-ok",
            4_000_000_000,
            1,
            BASIS_DIGEST_V1,
            full_grants(),
        )?,
        &clean_drain_schedule(),
    )?;
    assert_eq!(stopped.new_state, ServiceState::InstalledStopped);

    // 3. Budget overdraft in Bytes must NOT partially consume CpuMillis.
    let bytes_tight = BudgetVector::new(BudgetVectorSpec {
        latency_ms: 5_000,
        tokens: 0,
        bytes: 30_000, // install takes 16_384, leaving 13_616 (< start's 32_768)
        model_calls: 0,
        cpu_millis: 100, // install takes 25, leaving 75 (>= start's 40, >= rotate's 15)
        accelerator_millis: 0,
        energy_millijoules: 0,
        network_bytes: 0,
        storage_operations: 10,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    })?;
    let mut bctrl = ServiceDaemonController::new(bytes_tight);
    bctrl.install(
        &make_auth("bt-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        make_spec(ServicePlatform::LinuxSystemd, "fss-site-budget", 1),
    )?;
    // Repeated refused start() calls fail on Bytes and must not drain CpuMillis (75 remains).
    for idx in 0..3 {
        assert!(matches!(
            bctrl.start(&make_auth(
                &format!("bt-start-{idx}"),
                2_000_000_000,
                1,
                BASIS_DIGEST_V1,
                full_grants(),
            )?),
            Err(ServiceLifecycleError::BudgetExhausted {
                dimension: BudgetDimension::Bytes,
                ..
            })
        ));
    }
    // A smaller operation (rotate_logs: 15 cpu, 8_192 bytes, 2 storage) must still succeed!
    let (rot, _) = bctrl.rotate_logs(
        &make_auth("bt-rot", 3_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        &LogWriteBatch {
            appended_bytes: 1_024,
            sample_lines: vec!["level=info msg=still_has_cpu_budget".to_owned()],
        },
    )?;
    assert_eq!(rot.effect_state, EffectState::Verified);

    // 4. Failed start (invalid empty trace_id rejected by AuthorityCx::root) must release the
    //    acquired lease and refund budget so a subsequent valid start succeeds cleanly.
    let mut lctrl = ServiceDaemonController::new(generous_budget()?);
    lctrl.install(
        &make_auth("lk-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        make_spec(ServicePlatform::LinuxSystemd, "fss-site-rollback", 1),
    )?;
    let mut bad_start_auth = make_auth("lk-bad", 2_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?;
    bad_start_auth.trace_id = String::new();
    assert!(matches!(
        lctrl.start(&bad_start_auth),
        Err(ServiceLifecycleError::RuntimeRegionFailure { .. })
    ));
    assert_eq!(lctrl.state(), ServiceState::InstalledStopped);
    let recovered_start = lctrl.start(&make_auth(
        "lk-ok",
        3_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    assert_eq!(recovered_start.new_state, ServiceState::Running);

    // 5. Restart with enough budget for stop (35, 16_384, 2) but not start (40, 32_768, 3)
    //    must refuse BEFORE stopping the running daemon.
    let restart_tight = BudgetVector::new(BudgetVectorSpec {
        latency_ms: 5_000,
        tokens: 0,
        bytes: 80_000, // install (16_384) + start (32_768) = 49_152 -> 30_848 left (< 49_152)
        model_calls: 0,
        cpu_millis: 500,
        accelerator_millis: 0,
        energy_millijoules: 0,
        network_bytes: 0,
        storage_operations: 50,
        privacy_exposure: 0.0,
        operator_attention_seconds: 0.0,
    })?;
    let mut rctrl = ServiceDaemonController::new(restart_tight);
    rctrl.install(
        &make_auth("rt-inst", 1_000_000_000, 1, BASIS_DIGEST_V1, full_grants())?,
        make_spec(ServicePlatform::LinuxSystemd, "fss-site-restart", 1),
    )?;
    rctrl.start(&make_auth(
        "rt-start",
        2_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?)?;
    assert!(matches!(
        rctrl.restart(
            &make_auth(
                "rt-restart",
                3_000_000_000,
                1,
                BASIS_DIGEST_V1,
                full_grants()
            )?,
            &clean_drain_schedule(),
        ),
        Err(ServiceLifecycleError::BudgetExhausted {
            dimension: BudgetDimension::Bytes,
            ..
        })
    ));
    assert_eq!(rctrl.state(), ServiceState::Running);

    // 6. Restart with invalid empty trace_id must refuse BEFORE stopping the running daemon.
    let mut bad_restart_auth = make_auth(
        "lk-restart-bad",
        4_000_000_000,
        1,
        BASIS_DIGEST_V1,
        full_grants(),
    )?;
    bad_restart_auth.trace_id = String::new();
    assert!(matches!(
        lctrl.restart(&bad_restart_auth, &clean_drain_schedule()),
        Err(ServiceLifecycleError::RuntimeRegionFailure { .. })
    ));
    assert_eq!(lctrl.state(), ServiceState::Running);
    Ok(())
}
