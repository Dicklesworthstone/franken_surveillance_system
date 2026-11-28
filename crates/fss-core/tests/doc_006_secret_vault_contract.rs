#![forbid(unsafe_code)]
//! DOC-006 (`fss-x4a.5.6`): Typed secret handles, platform-appropriate provider gating,
//! capability + adapter scoped borrows, lease TTL expiry, monotone rotation, permanent
//! tombstoned revocation, fail-closed non-secret audit, and zero-secret fixture proof.

use std::collections::BTreeSet;
use std::error::Error;
use std::time::Instant;

use fss_core::config_lifecycle::DeploymentProfile;
use fss_core::effect::EffectAuthority;
use fss_core::secret_vault::{
    BorrowSecretParams, CAP_SECRET_REVOKE, CAP_SECRET_ROTATE, MAX_SECRET_LEASE_TTL_NS,
    RegisterSecretParams, SECRET_ACCESS_RECEIPT_DOMAIN, SECRET_ROTATION_RECEIPT_DOMAIN,
    SecretLifecycleTransition, SecretProviderKind, SecretProviderVault, SecretVaultError,
    SecretVersionState, ZeroizingSecretMaterial, verify_zero_secret_fixture,
};
use fss_core::telemetry::{AppendOnlyAuditLog, AuditSinkState, CorrelationContext};
use fss_core::{ContentDigest, OperationId, ResourcePressure, TimestampNs};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn corr(tag: &str) -> TestResult<CorrelationContext> {
    let mut ctx = CorrelationContext::new(format!("trace:doc006:{tag}"), format!("span:{tag}"))?;
    ctx.effect_operation_id = Some(OperationId::parse(format!("op:doc006-{tag}"))?);
    Ok(ctx)
}

#[test]
fn doc_006_provider_gating_scoped_borrow_and_zero_echo_diagnostics() -> TestResult {
    let start = Instant::now();

    // 1. MemoryReferenceTestProvider forbidden in production/air-gapped profiles;
    //    OsKeyring forbidden in HardenedAirGapped; HSM & EncryptedLocalVault admitted everywhere.
    assert!(matches!(
        SecretProviderVault::new(
            "vault:prod",
            SecretProviderKind::MemoryReferenceTestProvider,
            DeploymentProfile::OwnerPrivateSite,
        ),
        Err(SecretVaultError::ProviderProhibitedForProfile { .. })
    ));
    assert!(matches!(
        SecretProviderVault::new(
            "vault:airgap",
            SecretProviderKind::OsKeyring,
            DeploymentProfile::HardenedAirGapped,
        ),
        Err(SecretVaultError::ProviderProhibitedForProfile { .. })
    ));
    // "latest" alias rejected in vault namespace / key_id.
    assert!(matches!(
        SecretProviderVault::new(
            "vault:latest",
            SecretProviderKind::EncryptedLocalVault,
            DeploymentProfile::OwnerPrivateSite,
        ),
        Err(SecretVaultError::InvalidLabel("vault_namespace"))
    ));

    let mut vault = SecretProviderVault::new(
        "vault:site-alpha",
        SecretProviderKind::EncryptedLocalVault,
        DeploymentProfile::OwnerPrivateSite,
    )?;
    let mut audit = AppendOnlyAuditLog::new(128)?;

    let raw_bytes = b"rtsp-owner-credential-v1-alpha-991".to_vec();
    let mat = ZeroizingSecretMaterial::new(raw_bytes.clone())?;
    // Debug and Display NEVER echo bytes or length!
    assert_eq!(format!("{mat:?}"), "[REDACTED]");
    assert_eq!(format!("{mat}"), "[REDACTED]");

    let rot_auth = EffectAuthority::new("operator:owner", CAP_SECRET_ROTATE, Some(1))?;
    let bad_auth = EffectAuthority::new("agent:reader", "CAP-AGENT-QUERY-001", Some(1))?;

    // Unauthorized registration refused fail-closed and audited.
    assert!(matches!(
        vault.register_secret(
            RegisterSecretParams {
                key_id: "cam-driveway-rtsp".to_owned(),
                required_capability: "CAP-ADAPTER-RTSP-001".to_owned(),
                allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
                policy_digest: ContentDigest::sha256(b"pol:doc006"),
                material: mat.clone(),
            },
            &bad_auth,
            &corr("unauth-reg")?,
            &mut audit,
            TimestampNs(10),
        ),
        Err(SecretVaultError::Unauthorized { .. })
    ));

    // Authorized registration succeeds with verified non-secret handle & rotation receipt.
    let (handle_v1, reg_receipt) = vault.register_secret(
        RegisterSecretParams {
            key_id: "cam-driveway-rtsp".to_owned(),
            required_capability: "CAP-ADAPTER-RTSP-001".to_owned(),
            allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
            policy_digest: ContentDigest::sha256(b"pol:doc006"),
            material: mat,
        },
        &rot_auth,
        &corr("reg-v1")?,
        &mut audit,
        TimestampNs(20),
    )?;
    assert_eq!(handle_v1.version, 1);
    assert_eq!(handle_v1.state, SecretVersionState::Active);
    assert_eq!(
        reg_receipt.transition,
        SecretLifecycleTransition::Registered
    );
    assert!(reg_receipt.verify().is_ok());

    // Tamper check on rotation receipt.
    let mut bad_rec = reg_receipt.clone();
    bad_rec.target_version = 99;
    assert_eq!(bad_rec.verify(), Err(SecretVaultError::ReceiptTampered));

    // Cross-adapter reuse REFUSED even with matching capability!
    let cam_auth = EffectAuthority::new("svc:rtsp", "CAP-ADAPTER-RTSP-001", Some(1))?;
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-driveway-rtsp".to_owned(),
                version_pin: 1,
                adapter_id: "adapter:vendor-cloud-other".to_owned(),
                lease_ttl_ns: 60_000_000_000,
                now: TimestampNs(30),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("cross-adapter")?,
            &mut audit,
        ),
        Err(SecretVaultError::Unauthorized { .. })
    ));

    // Over-bound lease TTL (> MAX_SECRET_LEASE_TTL_NS) refused fail-closed.
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-driveway-rtsp".to_owned(),
                version_pin: 1,
                adapter_id: "adapter:rtsp-driveway".to_owned(),
                lease_ttl_ns: MAX_SECRET_LEASE_TTL_NS + 1,
                now: TimestampNs(35),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("ttl-overflow")?,
            &mut audit,
        ),
        Err(SecretVaultError::InvalidLeaseTtl)
    ));

    // Exact adapter + capability borrow succeeds; material accessible ONLY while lease live.
    let lease = vault.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-driveway-rtsp".to_owned(),
            version_pin: 1,
            adapter_id: "adapter:rtsp-driveway".to_owned(),
            lease_ttl_ns: 1_000,
            now: TimestampNs(40),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-v1")?,
        &mut audit,
    )?;
    assert!(lease.access_receipt.verify().is_ok());
    assert!(!format!("{lease:?}").contains("rtsp-owner-credential"));
    let matched = lease.use_material(&vault, TimestampNs(500), |b| b == raw_bytes.as_slice())?;
    assert!(matched);

    // Expired lease fails closed at use time!
    assert!(matches!(
        lease.use_material(&vault, TimestampNs(1_040), |b| b.len()),
        Err(SecretVaultError::LeaseExpired { .. })
    ));

    // Verify audit chain integrity and ZERO plaintext credential leakage in all audit records.
    assert!(AppendOnlyAuditLog::verify_chain(audit.records()).is_ok());
    let mut audit_dump = String::new();
    for rec in audit.records() {
        audit_dump.push_str(&rec.detail);
        audit_dump.push('\n');
    }
    let sensitive = BTreeSet::from(["rtsp-owner-credential-v1-alpha-991"]);
    assert!(verify_zero_secret_fixture(&audit_dump, &sensitive).is_ok());
    assert_eq!(
        verify_zero_secret_fixture("leaked rtsp-owner-credential-v1-alpha-991", &sensitive),
        Err(SecretVaultError::FixtureContainsSecretMaterial)
    );

    emit_caplog(
        "doc_006_provider_gating_scoped_borrow_and_zero_echo_diagnostics",
        start.elapsed().as_millis(),
        &format!(
            "{{\"access_domain\":\"{}\",\"rotation_domain\":\"{}\",\"cross_adapter_refused\":true,\"lease_expiry_enforced\":true,\"zero_echo_audit_verified\":true,\"audit_records\":{}}}",
            SECRET_ACCESS_RECEIPT_DOMAIN,
            SECRET_ROTATION_RECEIPT_DOMAIN,
            audit.records().len()
        ),
    );
    Ok(())
}

#[test]
fn doc_006_monotone_rotation_revocation_tombstone_and_fail_closed_audit() -> TestResult {
    let start = Instant::now();
    let mut vault = SecretProviderVault::new(
        "vault:site-beta",
        SecretProviderKind::HardwareSecurityModule,
        DeploymentProfile::HardenedAirGapped,
    )?;
    let mut audit = AppendOnlyAuditLog::new(128)?;

    let rot_auth = EffectAuthority::new("operator:owner", CAP_SECRET_ROTATE, Some(1))?;
    let rev_auth = EffectAuthority::new("operator:owner", CAP_SECRET_REVOKE, Some(1))?;
    let cam_auth = EffectAuthority::new("svc:onvif", "CAP-ADAPTER-ONVIF-001", Some(1))?;

    let (_, _) = vault.register_secret(
        RegisterSecretParams {
            key_id: "cam-gate-onvif".to_owned(),
            required_capability: "CAP-ADAPTER-ONVIF-001".to_owned(),
            allowed_adapter_id: "adapter:onvif-gate".to_owned(),
            policy_digest: ContentDigest::sha256(b"pol:gate"),
            material: ZeroizingSecretMaterial::new(b"v1-gate-pass-9001".to_vec())?,
        },
        &rot_auth,
        &corr("reg")?,
        &mut audit,
        TimestampNs(10),
    )?;

    let lease_v1 = vault.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-gate-onvif".to_owned(),
            version_pin: 1,
            adapter_id: "adapter:onvif-gate".to_owned(),
            lease_ttl_ns: 60_000,
            now: TimestampNs(20),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-1")?,
        &mut audit,
    )?;

    // Rotation refuses identical material reuse!
    assert_eq!(
        vault.rotate_secret(
            "cam-gate-onvif",
            ZeroizingSecretMaterial::new(b"v1-gate-pass-9001".to_vec())?,
            &rot_auth,
            &corr("reuse")?,
            &mut audit,
            TimestampNs(30),
        ),
        Err(SecretVaultError::MaterialReuseRefused)
    );

    // Valid rotation advances to v2 and immediately invalidates lease_v1!
    let (h_v2, rot_rec) = vault.rotate_secret(
        "cam-gate-onvif",
        ZeroizingSecretMaterial::new(b"v2-gate-pass-9002".to_vec())?,
        &rot_auth,
        &corr("rot-2")?,
        &mut audit,
        TimestampNs(40),
    )?;
    assert_eq!(h_v2.version, 2);
    assert_eq!(rot_rec.prior_version, Some(1));
    assert_eq!(rot_rec.target_version, 2);
    assert_eq!(rot_rec.invalidated_lease_count, 1);
    assert!(rot_rec.verify().is_ok());

    // Old lease_v1 fails closed with LeaseInvalidated even before its wall-clock TTL!
    assert!(matches!(
        lease_v1.use_material(&vault, TimestampNs(45), |b| b.len()),
        Err(SecretVaultError::LeaseInvalidated { .. })
    ));
    // Borrowing stale version_pin=1 fails closed with StaleVersion!
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-gate-onvif".to_owned(),
                version_pin: 1,
                adapter_id: "adapter:onvif-gate".to_owned(),
                lease_ttl_ns: 60_000,
                now: TimestampNs(50),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("stale-borrow")?,
            &mut audit,
        ),
        Err(SecretVaultError::StaleVersion {
            requested: 1,
            active: 2
        })
    ));

    // Borrow v2 succeeds, then permanent revocation tombstones v2 and kills lease_v2!
    let lease_v2 = vault.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-gate-onvif".to_owned(),
            version_pin: 2,
            adapter_id: "adapter:onvif-gate".to_owned(),
            lease_ttl_ns: 60_000,
            now: TimestampNs(60),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-2")?,
        &mut audit,
    )?;
    let rev_rec = vault.revoke_secret(
        "cam-gate-onvif",
        2,
        &rev_auth,
        &corr("rev-2")?,
        &mut audit,
        TimestampNs(70),
    )?;
    assert_eq!(rev_rec.transition, SecretLifecycleTransition::Revoked);
    assert_eq!(rev_rec.invalidated_lease_count, 1);
    assert!(rev_rec.verify().is_ok());
    assert_eq!(
        vault.handle("cam-gate-onvif", 2).map(|h| h.state),
        Some(SecretVersionState::RevokedTombstone)
    );
    assert!(matches!(
        lease_v2.use_material(&vault, TimestampNs(75), |b| b.len()),
        Err(SecretVaultError::LeaseInvalidated { .. })
    ));
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-gate-onvif".to_owned(),
                version_pin: 2,
                adapter_id: "adapter:onvif-gate".to_owned(),
                lease_ttl_ns: 60_000,
                now: TimestampNs(80),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("revoked-borrow")?,
            &mut audit,
        ),
        Err(SecretVaultError::Revoked { version: 2 })
    ));

    // Cancellation, critical resource pressure, and unavailable audit sink ALL fail closed!
    let (_, _) = vault.rotate_secret(
        "cam-gate-onvif",
        ZeroizingSecretMaterial::new(b"v3-gate-pass-9003".to_vec())?,
        &rot_auth,
        &corr("rot-3")?,
        &mut audit,
        TimestampNs(90),
    )?;
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-gate-onvif".to_owned(),
                version_pin: 3,
                adapter_id: "adapter:onvif-gate".to_owned(),
                lease_ttl_ns: 60_000,
                now: TimestampNs(95),
                pressure: ResourcePressure::Nominal,
                cancelled: true,
            },
            &cam_auth,
            &corr("cancel")?,
            &mut audit,
        ),
        Err(SecretVaultError::Cancelled)
    ));
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-gate-onvif".to_owned(),
                version_pin: 3,
                adapter_id: "adapter:onvif-gate".to_owned(),
                lease_ttl_ns: 60_000,
                now: TimestampNs(96),
                pressure: ResourcePressure::Critical,
                cancelled: false,
            },
            &cam_auth,
            &corr("pressure")?,
            &mut audit,
        ),
        Err(SecretVaultError::ResourcePressureRefused)
    ));

    audit.set_sink_state(AuditSinkState::Unavailable {
        reason: "audit disk full".to_owned(),
    });
    assert!(matches!(
        vault.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-gate-onvif".to_owned(),
                version_pin: 3,
                adapter_id: "adapter:onvif-gate".to_owned(),
                lease_ttl_ns: 60_000,
                now: TimestampNs(100),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("audit-down")?,
            &mut audit,
        ),
        Err(SecretVaultError::AuditFailClosed(_))
    ));

    // Config export carries ONLY non-secret SecretRef handles (zero raw bytes).
    let refs = vault.export_secret_refs();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].version_pin, 3);
    assert!(!refs[0].revoked);

    emit_caplog(
        "doc_006_monotone_rotation_revocation_tombstone_and_fail_closed_audit",
        start.elapsed().as_millis(),
        &format!(
            "{{\"rotation_verified\":true,\"tombstone_revocation_verified\":true,\"fail_closed_audit_verified\":true,\"exported_refs\":{}}}",
            refs.len()
        ),
    );
    Ok(())
}

#[test]
fn doc_006_cross_vault_lease_replay_and_backdated_clock_fail_closed() -> TestResult {
    let mut vault_a = SecretProviderVault::new(
        "vault:site-a",
        SecretProviderKind::HardwareSecurityModule,
        DeploymentProfile::HardenedAirGapped,
    )?;
    let mut vault_b = SecretProviderVault::new(
        "vault:site-b",
        SecretProviderKind::HardwareSecurityModule,
        DeploymentProfile::HardenedAirGapped,
    )?;
    let mut audit = AppendOnlyAuditLog::new(64)?;
    let rot_auth = EffectAuthority::new("operator:owner", CAP_SECRET_ROTATE, Some(1))?;
    let cam_auth = EffectAuthority::new("svc:rtsp", "CAP-ADAPTER-RTSP-CRED-001", Some(1))?;

    for (vault, mat) in [
        (&mut vault_a, b"secret-site-a-v1".to_vec()),
        (&mut vault_b, b"secret-site-b-v1".to_vec()),
    ] {
        vault.register_secret(
            RegisterSecretParams {
                key_id: "cam-front-rtsp".to_owned(),
                required_capability: "CAP-ADAPTER-RTSP-CRED-001".to_owned(),
                allowed_adapter_id: "adapter:rtsp-front".to_owned(),
                policy_digest: ContentDigest::sha256(b"pol:front"),
                material: ZeroizingSecretMaterial::new(mat)?,
            },
            &rot_auth,
            &corr("reg-cross")?,
            &mut audit,
            TimestampNs(10),
        )?;
    }

    let lease_a = vault_a.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-front-rtsp".to_owned(),
            version_pin: 1,
            adapter_id: "adapter:rtsp-front".to_owned(),
            lease_ttl_ns: 1_000,
            now: TimestampNs(100),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-a")?,
        &mut audit,
    )?;
    let _lease_b = vault_b.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-front-rtsp".to_owned(),
            version_pin: 1,
            adapter_id: "adapter:rtsp-front".to_owned(),
            lease_ttl_ns: 1_000,
            now: TimestampNs(100),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-b")?,
        &mut audit,
    )?;

    // Backdated clock before issued_at fails closed!
    assert!(matches!(
        lease_a.use_material(&vault_a, TimestampNs(99), |b| b.len()),
        Err(SecretVaultError::LeaseExpired { .. })
    ));

    // Replaying vault_a's lease #1 against vault_b (which ALSO has live lease #1 on the same
    // key_id/version!) MUST fail closed on vault_namespace / handle_digest mismatch!
    assert!(matches!(
        lease_a.use_material(&vault_b, TimestampNs(200), |b| b.len()),
        Err(SecretVaultError::LeaseInvalidated { lease_id: 1 })
    ));

    // Mutated lease handle metadata (e.g., different key_id or policy_digest) MUST fail closed
    // even against the owning vault where lease_id=1 is live!
    let mut forged = lease_a;
    forged.handle.policy_digest = ContentDigest::sha256(b"pol:tampered");
    assert!(matches!(
        forged.use_material(&vault_a, TimestampNs(200), |b| b.len()),
        Err(SecretVaultError::LeaseInvalidated { lease_id: 1 })
    ));
    Ok(())
}

#[test]
fn doc_006_same_namespace_cross_vault_replay_fail_closed_denial_audit_and_expiry_pruning()
-> TestResult {
    // 1. Two distinct vaults with the EXACT same namespace, slot, and lease_id=1 MUST NOT accept
    //    each other's leases even if vault_a revoked its own lease while vault_b's lease is live.
    let mut vault_a = SecretProviderVault::new(
        "vault:shared-ns",
        SecretProviderKind::HardwareSecurityModule,
        DeploymentProfile::HardenedAirGapped,
    )?;
    let mut vault_b = SecretProviderVault::new(
        "vault:shared-ns",
        SecretProviderKind::HardwareSecurityModule,
        DeploymentProfile::HardenedAirGapped,
    )?;
    let mut audit = AppendOnlyAuditLog::new(64)?;
    let rot_auth = EffectAuthority::new("operator:owner", CAP_SECRET_ROTATE, Some(1))?;
    let rev_auth = EffectAuthority::new("operator:owner", CAP_SECRET_REVOKE, Some(1))?;
    let cam_auth = EffectAuthority::new("svc:rtsp", "CAP-ADAPTER-RTSP-CRED-001", Some(1))?;
    let bad_auth = EffectAuthority::new("agent:reader", "CAP-AGENT-QUERY-001", Some(1))?;

    for (vault, mat) in [
        (&mut vault_a, b"secret-vault-a-only".to_vec()),
        (&mut vault_b, b"secret-vault-b-only".to_vec()),
    ] {
        vault.register_secret(
            RegisterSecretParams {
                key_id: "cam-shared".to_owned(),
                required_capability: "CAP-ADAPTER-RTSP-CRED-001".to_owned(),
                allowed_adapter_id: "adapter:rtsp-shared".to_owned(),
                policy_digest: ContentDigest::sha256(b"pol:shared"),
                material: ZeroizingSecretMaterial::new(mat)?,
            },
            &rot_auth,
            &corr("reg-same-ns")?,
            &mut audit,
            TimestampNs(10),
        )?;
    }

    let lease_a = vault_a.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-shared".to_owned(),
            version_pin: 1,
            adapter_id: "adapter:rtsp-shared".to_owned(),
            lease_ttl_ns: 1_000,
            now: TimestampNs(100),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-same-a")?,
        &mut audit,
    )?;
    let _lease_b = vault_b.borrow_for_capability(
        &BorrowSecretParams {
            key_id: "cam-shared".to_owned(),
            version_pin: 1,
            adapter_id: "adapter:rtsp-shared".to_owned(),
            lease_ttl_ns: 1_000,
            now: TimestampNs(100),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &cam_auth,
        &corr("borrow-same-b")?,
        &mut audit,
    )?;

    vault_a.revoke_secret(
        "cam-shared",
        1,
        &rev_auth,
        &corr("rev-same-a")?,
        &mut audit,
        TimestampNs(150),
    )?;
    assert_eq!(
        lease_a.use_material(&vault_b, TimestampNs(200), |b| b.len()),
        Err(SecretVaultError::LeaseInvalidated { lease_id: 1 })
    );

    // 2. Unauthorized rotate_secret and revoke_secret MUST append denial audit records, and all
    //    denial paths MUST fail closed with AuditFailClosed when the audit sink is unavailable.
    let before_denials = audit.records().len();
    assert!(matches!(
        vault_b.rotate_secret(
            "cam-shared",
            ZeroizingSecretMaterial::new(b"unauth-rot-mat".to_vec())?,
            &bad_auth,
            &corr("unauth-rot")?,
            &mut audit,
            TimestampNs(210),
        ),
        Err(SecretVaultError::Unauthorized { .. })
    ));
    assert!(matches!(
        vault_b.revoke_secret(
            "cam-shared",
            1,
            &bad_auth,
            &corr("unauth-rev")?,
            &mut audit,
            TimestampNs(220),
        ),
        Err(SecretVaultError::Unauthorized { .. })
    ));
    assert_eq!(audit.records().len(), before_denials + 2);

    audit.set_sink_state(AuditSinkState::Unavailable {
        reason: "audit storage offline".to_owned(),
    });
    assert!(matches!(
        vault_b.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-shared".to_owned(),
                version_pin: 1,
                adapter_id: "adapter:wrong".to_owned(),
                lease_ttl_ns: 1_000,
                now: TimestampNs(230),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("audit-fail-deny-borrow")?,
            &mut audit,
        ),
        Err(SecretVaultError::AuditFailClosed(_))
    ));
    assert!(matches!(
        vault_b.rotate_secret(
            "cam-shared",
            ZeroizingSecretMaterial::new(b"unauth-rot-mat-2".to_vec())?,
            &bad_auth,
            &corr("audit-fail-deny-rot")?,
            &mut audit,
            TimestampNs(231),
        ),
        Err(SecretVaultError::AuditFailClosed(_))
    ));
    assert!(matches!(
        vault_b.revoke_secret(
            "cam-shared",
            1,
            &bad_auth,
            &corr("audit-fail-deny-rev")?,
            &mut audit,
            TimestampNs(232),
        ),
        Err(SecretVaultError::AuditFailClosed(_))
    ));
    audit.set_sink_state(AuditSinkState::Healthy);

    // 3. Timestamp overflow on now + lease_ttl_ns MUST fail with InvalidLeaseTtl BEFORE auditing.
    let before_overflow = audit.records().len();
    assert!(matches!(
        vault_b.borrow_for_capability(
            &BorrowSecretParams {
                key_id: "cam-shared".to_owned(),
                version_pin: 1,
                adapter_id: "adapter:rtsp-shared".to_owned(),
                lease_ttl_ns: 100,
                now: TimestampNs(i128::MAX - 10),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &cam_auth,
            &corr("ttl-ts-overflow")?,
            &mut audit,
        ),
        Err(SecretVaultError::InvalidLeaseTtl)
    ));
    assert_eq!(audit.records().len(), before_overflow);

    // 4. Expired leases (vault_b's lease_id=1 expired at TimestampNs(1_100)) MUST be pruned
    //    and NOT counted as active invalidated leases on a later rotation.
    let (_, rot_rec) = vault_b.rotate_secret(
        "cam-shared",
        ZeroizingSecretMaterial::new(b"secret-vault-b-v2".to_vec())?,
        &rot_auth,
        &corr("rot-after-expiry")?,
        &mut audit,
        TimestampNs(2_000),
    )?;
    assert_eq!(rot_rec.invalidated_lease_count, 0);
    assert!(AppendOnlyAuditLog::verify_chain(audit.records()).is_ok());
    Ok(())
}
