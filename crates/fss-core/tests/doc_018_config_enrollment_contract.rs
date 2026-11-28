#![forbid(unsafe_code)]
//! Contract & fault proof suite for `DOC-018` (`fss-x4a.5.18`):
//! Versioned configuration generations, dry-run migrations, atomic rollback,
//! opaque secret references, device onboarding/enrollment/revocation, capability
//! grant/revocation, profile selection, and generated examples.

use std::error::Error;
use std::time::Instant;

use fss_core::config_lifecycle::{
    CAP_AUTHORITY_ADMIN, CAP_CONFIG_MIGRATE, CAP_CONFIG_ROLLBACK, CAP_DEVICE_ENROLL,
    CapabilityGrantRecord, ConfigError, ConfigGenerationSpec, ConfigLifecycleManager,
    ConfigSchemaVersion, DeploymentProfile, DeviceOwnershipProof, EnrollmentState,
    GrantLifecycleState, SecretRef,
};
use fss_core::effect::EffectAuthority;
use fss_core::telemetry::{AppendOnlyAuditLog, AuditSinkState, CorrelationContext};
use fss_core::{ContentDigest, OperationId, ResourcePressure, TimestampNs};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn auth(cap: &str, fence: u64) -> TestResult<EffectAuthority> {
    Ok(EffectAuthority::new("operator:owner", cap, Some(fence))?)
}

fn corr(span: &str) -> TestResult<CorrelationContext> {
    Ok(CorrelationContext::new("trace:doc018:001", span)?)
}

#[test]
fn doc_018_generated_examples_schema_validation_and_secret_hygiene() -> TestResult {
    let start = Instant::now();
    // 1. Both generated examples are deterministic, schema-valid, and secret-free.
    let ex_home = ConfigGenerationSpec::example_owner_private_site(TimestampNs(100));
    let ex_airgap = ConfigGenerationSpec::example_hardened_air_gapped(TimestampNs(100));
    ex_home.validate()?;
    ex_airgap.validate()?;
    assert_ne!(ex_home.generation_digest(), ex_airgap.generation_digest());

    // 2. Unknown future schema version fails closed!
    let mut bad_ver = ex_home.clone();
    bad_ver.schema_version = ConfigSchemaVersion::Unsupported(99);
    assert_eq!(
        bad_ver.validate(),
        Err(ConfigError::UnsupportedSchemaVersion(99))
    );

    // 3. Floating "latest" alias refused!
    let mut bad_latest = ex_home.clone();
    bad_latest.generation_id = "cfg:site:latest".into();
    assert!(matches!(
        bad_latest.validate(),
        Err(ConfigError::ForbiddenLatestAlias(_))
    ));

    // 4. Plaintext secrets/tokens/credentialed URIs refused fail-closed without echoing!
    let mut bad_secret = ex_home.clone();
    bad_secret.secret_refs.insert(
        "leaked".into(),
        SecretRef {
            vault_namespace: "rtsp://admin:hunter2@10.0.0.1/live".into(),
            key_id: "slot-1".into(),
            version_pin: 1,
            policy_digest: ContentDigest::sha256(b"p"),
            rotated_at: TimestampNs(100),
            revoked: false,
        },
    );
    let Err(err) = bad_secret.validate() else {
        return Err("expected plaintext secret validation refusal".into());
    };
    assert!(matches!(err, ConfigError::PlaintextSecretForbidden { .. }));
    assert!(!err.to_string().contains("hunter2"));

    // 5. HardenedAirGapped refuses disabling privacy masks, and all profiles refuse offline=false.
    let mut bad_mask = ex_airgap.clone();
    bad_mask.require_privacy_masks = false;
    assert!(matches!(
        bad_mask.validate(),
        Err(ConfigError::InvalidField {
            field: "require_privacy_masks",
            ..
        })
    ));
    let mut bad_online = ex_home;
    bad_online.require_offline_models = false;
    assert!(matches!(
        bad_online.validate(),
        Err(ConfigError::InvalidField {
            field: "require_offline_models",
            ..
        })
    ));

    emit_caplog(
        "doc_018_examples_and_schema_hygiene",
        start.elapsed().as_millis(),
        "{\"requirement\":\"DOC-018\",\"examples_valid\":2,\"refusals_verified\":5}",
    );
    Ok(())
}

#[test]
fn doc_018_dry_run_migration_idempotency_cancellation_pressure_and_rollback() -> TestResult {
    let start = Instant::now();
    let initial = ConfigGenerationSpec::example_owner_private_site(TimestampNs(100));
    let initial_digest = initial.generation_digest();
    let mut mgr = ConfigLifecycleManager::bootstrap(initial.clone())?;
    let mut audit = AppendOnlyAuditLog::new(64)?;

    // 1. Prepare candidate v2 migration (dry-run NEVER mutates active generation!).
    let mut v2 = initial;
    v2.generation_id = "cfg:owner-private:v2".into();
    v2.sequence_order = 2;
    v2.profile = DeploymentProfile::HardenedAirGapped;
    v2.retention_days = 90;
    v2.secret_refs.insert(
        "cam-back-rtsp".into(),
        SecretRef {
            vault_namespace: "vault:local-systemd-cred".into(),
            key_id: "cam-back-rtsp-v1".into(),
            version_pin: 1,
            policy_digest: ContentDigest::sha256(b"policy:adp-rtsp-001"),
            rotated_at: TimestampNs(200),
            revoked: false,
        },
    );

    // Wrong capability refused!
    assert!(matches!(
        mgr.dry_run_migration(
            v2.clone(),
            &auth("CAP-AGENT-QUERY-001", 1)?,
            TimestampNs(200)
        ),
        Err(ConfigError::AuthorityRefused(_))
    ));

    let plan = mgr.dry_run_migration(v2, &auth(CAP_CONFIG_MIGRATE, 1)?, TimestampNs(200))?;
    assert_eq!(mgr.active_digest(), initial_digest);
    assert!(plan.diff.profile_changed);
    assert!(plan.diff.privacy_or_retention_changed);

    // 2. Cancellation drains cleanly without mutating active state!
    assert_eq!(
        mgr.apply_migration(
            OperationId::parse("op:mig-cancel")?,
            plan.plan_digest,
            &auth(CAP_CONFIG_MIGRATE, 2)?,
            ResourcePressure::Nominal,
            true,
            TimestampNs(210),
            &mut audit,
            corr("span:cancel")?,
        ),
        Err(ConfigError::Cancelled("apply_migration"))
    );
    assert_eq!(mgr.active_digest(), initial_digest);

    // 3. Critical resource pressure refuses non-emergency migration!
    assert_eq!(
        mgr.apply_migration(
            OperationId::parse("op:mig-pressure")?,
            plan.plan_digest,
            &auth(CAP_CONFIG_MIGRATE, 3)?,
            ResourcePressure::Critical,
            false,
            TimestampNs(220),
            &mut audit,
            corr("span:pressure")?,
        ),
        Err(ConfigError::PressureRefused(ResourcePressure::Critical))
    );

    // 4. Audit sink failure fails consequential migration CLOSED!
    audit.set_sink_state(AuditSinkState::Unavailable {
        reason: "audit disk full".into(),
    });
    assert!(matches!(
        mgr.apply_migration(
            OperationId::parse("op:mig-audit-fail")?,
            plan.plan_digest,
            &auth(CAP_CONFIG_MIGRATE, 4)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(230),
            &mut audit,
            corr("span:audit-fail")?,
        ),
        Err(ConfigError::AuditFailedClosed(_))
    ));
    assert_eq!(mgr.active_digest(), initial_digest);
    audit.set_sink_state(AuditSinkState::Healthy);

    // 5. Authorized apply commits atomically, and duplicate operation_id is idempotent!
    let op_apply = OperationId::parse("op:mig-v2")?;
    let d1 = mgr.apply_migration(
        op_apply.clone(),
        plan.plan_digest,
        &auth(CAP_CONFIG_MIGRATE, 5)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(240),
        &mut audit,
        corr("span:apply")?,
    )?;
    assert_eq!(d1, plan.target_digest);
    assert_eq!(mgr.activation_epoch(), 2);
    let d_dup = mgr.apply_migration(
        op_apply,
        plan.plan_digest,
        &auth(CAP_CONFIG_MIGRATE, 5)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(241),
        &mut audit,
        corr("span:dup")?,
    )?;
    assert_eq!(d_dup, d1);
    assert_eq!(mgr.activation_epoch(), 2);

    // 6. Emergency rollback restores v1 cleanly!
    let rb = mgr.rollback_to_previous(
        OperationId::parse("op:rb-v1")?,
        &auth(CAP_CONFIG_ROLLBACK, 6)?,
        TimestampNs(250),
        &mut audit,
        corr("span:rb")?,
    )?;
    assert_eq!(rb, initial_digest);
    assert_eq!(mgr.active().profile, DeploymentProfile::OwnerPrivateSite);
    assert_eq!(mgr.activation_epoch(), 3);
    AppendOnlyAuditLog::verify_chain(audit.records())?;

    emit_caplog(
        "doc_018_migration_and_rollback",
        start.elapsed().as_millis(),
        &format!(
            "{{\"requirement\":\"DOC-018\",\"dry_run_non_mutating\":true,\"idempotent_apply\":true,\"rollback_verified\":true,\"audit_records\":{}}}",
            audit.records().len()
        ),
    );
    Ok(())
}

#[test]
fn doc_018_device_onboarding_ownership_proof_capability_grants_and_revocation_tombstones()
-> TestResult {
    let start = Instant::now();
    let mut initial = ConfigGenerationSpec::example_owner_private_site(TimestampNs(100));
    initial.secret_refs.insert(
        "cam-garage-rtsp".into(),
        SecretRef {
            vault_namespace: "vault:local-systemd-cred".into(),
            key_id: "cam-garage-rtsp-v1".into(),
            version_pin: 1,
            policy_digest: ContentDigest::sha256(b"policy:adp-rtsp-001"),
            rotated_at: TimestampNs(100),
            revoked: false,
        },
    );
    let mut mgr = ConfigLifecycleManager::bootstrap(initial)?;
    let mut audit = AppendOnlyAuditLog::new(64)?;

    // 1. Unverified ownership proof MUST fail closed!
    let bad_proof = DeviceOwnershipProof {
        device_id: "cam:garage".into(),
        adapter_id: "ADP-RTSP-001".into(),
        hardware_fingerprint_digest: ContentDigest::sha256(b"hw:garage"),
        owner_principal: "operator:owner".into(),
        ownership_attestation_digest: ContentDigest::sha256(b"attest:garage"),
        secret_ref_key: "cam-garage-rtsp".into(),
        owner_authorized_verified: false,
    };
    assert!(matches!(
        mgr.enroll_device(
            bad_proof,
            &auth(CAP_DEVICE_ENROLL, 1)?,
            TimestampNs(200),
            &mut audit,
            corr("span:bad-proof")?,
        ),
        Err(ConfigError::OwnershipProofInvalid(_))
    ));

    // 2. Owner-verified device enrolls cleanly into a new immutable generation.
    let good_proof = DeviceOwnershipProof {
        device_id: "cam:garage".into(),
        adapter_id: "ADP-RTSP-001".into(),
        hardware_fingerprint_digest: ContentDigest::sha256(b"hw:garage"),
        owner_principal: "operator:owner".into(),
        ownership_attestation_digest: ContentDigest::sha256(b"attest:garage"),
        secret_ref_key: "cam-garage-rtsp".into(),
        owner_authorized_verified: true,
    };
    mgr.enroll_device(
        good_proof.clone(),
        &auth(CAP_DEVICE_ENROLL, 2)?,
        TimestampNs(210),
        &mut audit,
        corr("span:enroll")?,
    )?;
    assert_eq!(
        mgr.active().devices["cam:garage"].state,
        EnrollmentState::Enrolled
    );

    // 3. Revoking the device tombstones it + revokes its secret slot + bumps anti-rollback floor!
    mgr.revoke_device(
        "cam:garage",
        &auth(CAP_DEVICE_ENROLL, 3)?,
        true,
        TimestampNs(220),
        &mut audit,
        corr("span:revoke-dev")?,
    )?;
    assert_eq!(
        mgr.active().devices["cam:garage"].state,
        EnrollmentState::Revoked
    );
    assert!(mgr.active().secret_refs["cam-garage-rtsp"].revoked);

    // Attempting to resurrect the revoked device OR roll back below anti-rollback floor fails closed!
    assert!(matches!(
        mgr.enroll_device(
            good_proof,
            &auth(CAP_DEVICE_ENROLL, 4)?,
            TimestampNs(230),
            &mut audit,
            corr("span:resurrect-dev")?,
        ),
        Err(ConfigError::TombstoneResurrectionRefused { kind: "device", .. })
    ));
    assert!(matches!(
        mgr.rollback_to_previous(
            OperationId::parse("op:rb-below-floor")?,
            &auth(CAP_CONFIG_ROLLBACK, 5)?,
            TimestampNs(235),
            &mut audit,
            corr("span:rb-blocked")?,
        ),
        Err(ConfigError::AntiRollbackRefused { .. })
    ));

    // 4. Wildcard capability refused; scoped capability granted, verified effective, revoked,
    //    and tombstoned against resurrection!
    assert!(matches!(
        mgr.grant_capability(
            CapabilityGrantRecord {
                grant_id: "grant:wildcard".into(),
                principal: "agent:rogue".into(),
                capability: "CAP-*".into(),
                scope: "site:home".into(),
                state: GrantLifecycleState::Active,
                granted_at: TimestampNs(240),
                expires_at: TimestampNs(500),
            },
            &auth(CAP_AUTHORITY_ADMIN, 6)?,
            TimestampNs(240),
            &mut audit,
            corr("span:wildcard")?,
        ),
        Err(ConfigError::WildcardCapabilityForbidden(_))
    ));

    let scoped_grant = CapabilityGrantRecord {
        grant_id: "grant:export-incident-7".into(),
        principal: "agent:investigator".into(),
        capability: "CAP-EVIDENCE-EXPORT-001".into(),
        scope: "incident:7".into(),
        state: GrantLifecycleState::Active,
        granted_at: TimestampNs(250),
        expires_at: TimestampNs(1_000),
    };
    mgr.grant_capability(
        scoped_grant.clone(),
        &auth(CAP_AUTHORITY_ADMIN, 7)?,
        TimestampNs(250),
        &mut audit,
        corr("span:grant")?,
    )?;
    assert!(
        mgr.active().capability_grants["grant:export-incident-7"].is_effective_at(TimestampNs(500))
    );
    assert!(
        !mgr.active().capability_grants["grant:export-incident-7"]
            .is_effective_at(TimestampNs(1_001))
    );

    mgr.revoke_capability(
        "grant:export-incident-7",
        &auth(CAP_AUTHORITY_ADMIN, 8)?,
        TimestampNs(260),
        &mut audit,
        corr("span:revoke-grant")?,
    )?;
    assert!(
        !mgr.active().capability_grants["grant:export-incident-7"]
            .is_effective_at(TimestampNs(500))
    );
    assert!(matches!(
        mgr.grant_capability(
            scoped_grant,
            &auth(CAP_AUTHORITY_ADMIN, 9)?,
            TimestampNs(270),
            &mut audit,
            corr("span:resurrect-grant")?,
        ),
        Err(ConfigError::TombstoneResurrectionRefused { kind: "grant", .. })
    ));

    AppendOnlyAuditLog::verify_chain(audit.records())?;

    emit_caplog(
        "doc_018_enrollment_grants_and_revocation",
        start.elapsed().as_millis(),
        &format!(
            "{{\"requirement\":\"DOC-018\",\"ownership_proof_enforced\":true,\"revocation_tombstones_enforced\":true,\"anti_rollback_enforced\":true,\"audit_head\":\"{}\"}}",
            audit.head_digest()
        ),
    );
    Ok(())
}

#[test]
fn doc_018_regression_device_secrets_migration_tombstones_and_atomic_rollback() -> TestResult {
    // 1. EnrolledDevice plaintext secrets and inconsistent revoked_at timestamps fail validation.
    let initial = ConfigGenerationSpec::example_owner_private_site(TimestampNs(100));
    let mut bad_dev_secret = initial.clone();
    if let Some(dev) = bad_dev_secret.devices.get_mut("cam:front-porch") {
        dev.owner_principal = "Bearer secret_leaked_token_12345".into();
    }
    assert!(matches!(
        bad_dev_secret.validate(),
        Err(ConfigError::PlaintextSecretForbidden {
            field: "devices.owner_principal",
            ..
        })
    ));

    let mut bad_revoked_at = initial.clone();
    if let Some(dev) = bad_revoked_at.devices.get_mut("cam:front-porch") {
        dev.revoked_at = Some(TimestampNs(200));
    }
    assert!(matches!(
        bad_revoked_at.validate(),
        Err(ConfigError::InvalidField {
            field: "devices.revoked_at",
            ..
        })
    ));

    // 2. In-place grant privilege change MUST flag authority_surface_changed=true, and
    //    revocations committed via apply_migration MUST record permanent tombstones.
    let mut mgr = ConfigLifecycleManager::bootstrap(initial.clone())?;
    let mut audit = AppendOnlyAuditLog::new(64)?;

    let mut escalated = initial.clone();
    escalated.generation_id = "cfg:owner-private:v2".into();
    escalated.sequence_order = 2;
    if let Some(grant) = escalated.capability_grants.get_mut("grant:owner-query") {
        grant.capability = CAP_AUTHORITY_ADMIN.into();
    }
    let esc_plan =
        mgr.dry_run_migration(escalated, &auth(CAP_CONFIG_MIGRATE, 1)?, TimestampNs(150))?;
    assert!(esc_plan.diff.authority_surface_changed);

    let mut mig_revoke = initial.clone();
    mig_revoke.generation_id = "cfg:owner-private:v2-revoke".into();
    mig_revoke.sequence_order = 2;
    if let Some(grant) = mig_revoke.capability_grants.get_mut("grant:owner-query") {
        grant.state = GrantLifecycleState::Revoked;
    }
    let rev_plan =
        mgr.dry_run_migration(mig_revoke, &auth(CAP_CONFIG_MIGRATE, 2)?, TimestampNs(160))?;
    mgr.apply_migration(
        OperationId::parse("op:mig-revoke-grant")?,
        rev_plan.plan_digest,
        &auth(CAP_CONFIG_MIGRATE, 3)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(170),
        &mut audit,
        corr("span:mig-revoke")?,
    )?;

    // Resurrecting the migration-revoked grant MUST be refused!
    let mut resurrect = initial.clone();
    resurrect.generation_id = "cfg:owner-private:v3-resurrect".into();
    resurrect.sequence_order = 3;
    assert!(matches!(
        mgr.dry_run_migration(resurrect, &auth(CAP_CONFIG_MIGRATE, 4)?, TimestampNs(180)),
        Err(ConfigError::TombstoneResurrectionRefused { kind: "grant", .. })
    ));

    // 3. Failed rollback due to unavailable audit sink MUST NOT pop/destroy rollback stack,
    //    and MUST NOT advance highest_lease_fence so retry at the same fence succeeds cleanly!
    audit.set_sink_state(AuditSinkState::Unavailable {
        reason: "temporary audit outage".into(),
    });
    assert!(matches!(
        mgr.rollback_to_previous(
            OperationId::parse("op:rb-audit-fail")?,
            &auth(CAP_CONFIG_ROLLBACK, 10)?,
            TimestampNs(190),
            &mut audit,
            corr("span:rb-fail")?,
        ),
        Err(ConfigError::AuditFailedClosed(_))
    ));
    assert_eq!(mgr.rollback_stack().len(), 1);

    audit.set_sink_state(AuditSinkState::Healthy);
    // Retry at fence 5 (below the failed fence 10) proves failed rollback did not poison fence!
    mgr.rollback_to_previous(
        OperationId::parse("op:rb-retry-ok")?,
        &auth(CAP_CONFIG_ROLLBACK, 5)?,
        TimestampNs(200),
        &mut audit,
        corr("span:rb-retry")?,
    )?;
    // Tombstone from migration-revoked grant MUST remain Revoked after rollback!
    assert_eq!(
        mgr.active().capability_grants["grant:owner-query"].state,
        GrantLifecycleState::Revoked
    );
    Ok(())
}

#[test]
fn doc_018_regression_idempotency_auth_dry_run_fence_rollback_secret_ref_and_overwrite_guards()
-> TestResult {
    let initial = ConfigGenerationSpec::example_owner_private_site(TimestampNs(100));

    // 1. SecretRef MUST refuse floating "latest" aliases in vault_namespace and key_id.
    let bad_sref_ns = SecretRef {
        vault_namespace: "vault:site:latest".into(),
        key_id: "cam-front-rtsp-v1".into(),
        version_pin: 1,
        policy_digest: ContentDigest::sha256(b"pol"),
        rotated_at: TimestampNs(100),
        revoked: false,
    };
    assert!(matches!(
        bad_sref_ns.validate(),
        Err(ConfigError::ForbiddenLatestAlias(_))
    ));
    let bad_sref_key = SecretRef {
        vault_namespace: "vault:local".into(),
        key_id: "cam-front/latest".into(),
        version_pin: 1,
        policy_digest: ContentDigest::sha256(b"pol"),
        rotated_at: TimestampNs(100),
        revoked: false,
    };
    assert!(matches!(
        bad_sref_key.validate(),
        Err(ConfigError::ForbiddenLatestAlias(_))
    ));

    let mut mgr = ConfigLifecycleManager::bootstrap(initial.clone())?;
    let mut audit = AppendOnlyAuditLog::new(128)?;

    // 2. dry_run_migration MUST NOT advance highest_lease_fence (it is read-only planning).
    let mut v2 = initial.clone();
    v2.generation_id = "cfg:owner-private:v2".into();
    v2.sequence_order = 2;
    v2.retention_days = 45;
    let plan_v2 = mgr.dry_run_migration(v2, &auth(CAP_CONFIG_MIGRATE, 99)?, TimestampNs(110))?;

    let op_v2 = OperationId::parse("op:apply-v2")?;
    let applied = mgr.apply_migration(
        op_v2.clone(),
        plan_v2.plan_digest,
        &auth(CAP_CONFIG_MIGRATE, 5)?,
        ResourcePressure::Nominal,
        false,
        TimestampNs(120),
        &mut audit,
        corr("span:apply-v2")?,
    )?;
    assert_eq!(applied, plan_v2.target_digest);

    // 3. Idempotent replay MUST enforce authority & fence AND refuse conflicting plan/op kinds!
    assert!(matches!(
        mgr.apply_migration(
            op_v2.clone(),
            plan_v2.plan_digest,
            &auth("CAP-AGENT-QUERY-001", 5)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(121),
            &mut audit,
            corr("span:replay-unauth")?,
        ),
        Err(ConfigError::AuthorityRefused(_))
    ));
    assert!(matches!(
        mgr.apply_migration(
            op_v2.clone(),
            plan_v2.plan_digest,
            &auth(CAP_CONFIG_MIGRATE, 4)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(122),
            &mut audit,
            corr("span:replay-stale-fence")?,
        ),
        Err(ConfigError::AuthorityRefused(_))
    ));
    assert!(matches!(
        mgr.apply_migration(
            op_v2.clone(),
            ContentDigest::sha256(b"different-plan"),
            &auth(CAP_CONFIG_MIGRATE, 5)?,
            ResourcePressure::Nominal,
            false,
            TimestampNs(123),
            &mut audit,
            corr("span:replay-wrong-plan")?,
        ),
        Err(ConfigError::InvalidField {
            field: "operation_id",
            ..
        })
    ));
    assert!(matches!(
        mgr.rollback_to_previous(
            op_v2,
            &auth(CAP_CONFIG_ROLLBACK, 6)?,
            TimestampNs(124),
            &mut audit,
            corr("span:replay-cross-kind")?,
        ),
        Err(ConfigError::InvalidField {
            field: "operation_id",
            ..
        })
    ));

    // 4. Silent overwrite of an already-enrolled device or active grant MUST fail closed!
    assert!(matches!(
        mgr.enroll_device(
            DeviceOwnershipProof {
                device_id: "cam:front-porch".into(),
                adapter_id: "ADP-RTSP-001".into(),
                hardware_fingerprint_digest: ContentDigest::sha256(b"hw:spoofed"),
                owner_principal: "operator:attacker".into(),
                ownership_attestation_digest: ContentDigest::sha256(b"attest:spoofed"),
                secret_ref_key: "cam-front-rtsp".into(),
                owner_authorized_verified: true,
            },
            &auth(CAP_DEVICE_ENROLL, 6)?,
            TimestampNs(130),
            &mut audit,
            corr("span:overwrite-dev")?,
        ),
        Err(ConfigError::InvalidField {
            field: "device_id",
            ..
        })
    ));
    assert!(matches!(
        mgr.grant_capability(
            CapabilityGrantRecord {
                grant_id: "grant:owner-query".into(),
                principal: "agent:rogue".into(),
                capability: CAP_AUTHORITY_ADMIN.into(),
                scope: "site:home".into(),
                state: GrantLifecycleState::Active,
                granted_at: TimestampNs(130),
                expires_at: TimestampNs(900),
            },
            &auth(CAP_AUTHORITY_ADMIN, 6)?,
            TimestampNs(131),
            &mut audit,
            corr("span:overwrite-grant")?,
        ),
        Err(ConfigError::InvalidField {
            field: "grant_id",
            ..
        })
    ));

    // 5. Revoking a device without bumping anti-rollback floor and then rolling back MUST keep
    //    the device tombstoned WITH revoked_at set AND keep its exclusive secret_ref revoked!
    mgr.revoke_device(
        "cam:front-porch",
        &auth(CAP_DEVICE_ENROLL, 7)?,
        false,
        TimestampNs(140),
        &mut audit,
        corr("span:revoke-no-floor")?,
    )?;
    // Re-revoking an already-revoked device MUST fail closed (cannot rewrite revoked_at).
    assert!(matches!(
        mgr.revoke_device(
            "cam:front-porch",
            &auth(CAP_DEVICE_ENROLL, 7)?,
            false,
            TimestampNs(145),
            &mut audit,
            corr("span:rerevoke-dev")?,
        ),
        Err(ConfigError::InvalidField {
            field: "device_id",
            ..
        })
    ));
    mgr.rollback_to_previous(
        OperationId::parse("op:rb-after-dev-revoke")?,
        &auth(CAP_CONFIG_ROLLBACK, 8)?,
        TimestampNs(150),
        &mut audit,
        corr("span:rb-after-dev-revoke")?,
    )?;
    let dev = &mgr.active().devices["cam:front-porch"];
    assert_eq!(dev.state, EnrollmentState::Revoked);
    assert!(dev.revoked_at.is_some());
    assert!(mgr.active().secret_refs["cam-front-rtsp"].revoked);
    mgr.active().validate()?;
    AppendOnlyAuditLog::verify_chain(audit.records())?;
    Ok(())
}
