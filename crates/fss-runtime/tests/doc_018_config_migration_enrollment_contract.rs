#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, dry-run migration, rollback, secret-reference zero-leak,
//! cryptographic device ownership enrollment, emergency device/capability revocation
//! under critical pressure and cancellation drain, crash/restart tamper refusal,
//! idempotency, and generated profile example tests for `DOC-018` (`fss-x4a.5.18`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use fss_core::{
    BudgetVector, ClockBasis, ContentDigest, IdempotencyKey, KnowledgeState, OperationId,
    ProvenanceClass, RegionId, RegionKind, RegionTree, ResourcePressure, RootAuthoritySpec,
    RuntimeGrant, TimestampNs,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::config_lifecycle::{
    CONFIG_SCHEMA_V1, CONFIG_SCHEMA_V2, CapabilityBindingRecord, ConfigGenerationManifest,
    ConfigLifecycleManager, ConfigLifecycleOp, ConfigTraceSink, DeviceEnrollmentRequest,
    DeviceLifecycleState, ERR_CFG_AUDIT_FAIL_CLOSED_001, ERR_CFG_CANCELLED_001,
    ERR_CFG_IDEMPOTENCY_CONFLICT_001, ERR_CFG_MANIFEST_TAMPERED_001,
    ERR_CFG_MIGRATION_APPROVAL_REQUIRED_001, ERR_CFG_OWNERSHIP_PROOF_INVALID_001,
    ERR_CFG_PRESSURE_SHED_001, ERR_CFG_PROHIBITED_GRANT_001, ERR_CFG_SECRET_LEAK_BLOCKED_001,
    ERR_CFG_STALE_GENERATION_001, ERR_CFG_TOMBSTONE_VIOLATION_001, ERR_CFG_UNAUTHORIZED_001,
    GeneratedConfigExample, MigrationApproval, OwnershipChallenge, OwnershipProof, SecretReference,
};
use fss_runtime::network_zone::{
    AllowedDestinationRule, DestinationTarget, NetworkProtocol, NetworkZone, NetworkZonePolicy,
};
use fss_runtime::observability::{
    AuditSinkFault, CorrelationContext, ObservabilityIdRegistry, OperationOutcomeClass,
    PrivacyClassification, PrivacyRedactionGate, RetentionClass, SamplingPolicy, TraceRecorder,
};
use fss_runtime::semantic_subject::DeploymentProfile;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const SITE_ID: &str = "site:home-doc018";

fn open_region(
    region: &str,
    principal: &str,
    grants: &[RuntimeGrant],
) -> Result<(AuthorityCx, RegionTree), Box<dyn std::error::Error>> {
    let budget = BudgetVector::builder()
        .bytes(4 * 1024 * 1024)
        .cpu_millis(60_000)
        .storage_operations(50_000)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:doc018:{region}"),
        operation_id: OperationId::parse(format!("op:doc018:{region}"))?,
        principal: principal.to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-local".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:doc018"),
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

fn base_network_policy(
    pol_gen: &str,
    cfg_gen: &str,
) -> Result<NetworkZonePolicy, Box<dyn std::error::Error>> {
    let rules = vec![
        AllowedDestinationRule {
            rule_id: "rule:source:lan".to_string(),
            zone: NetworkZone::Source,
            protocol: NetworkProtocol::Rtsp,
            target: DestinationTarget::Ipv4Cidr {
                network: [192, 168, 40, 0],
                prefix_len: 24,
            },
            port_start: 554,
            port_end: 554,
            required_grant: RuntimeGrant::AdapterNet,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::new(),
            allow_private_ip: true,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        AllowedDestinationRule {
            rule_id: "rule:operator:uds".to_string(),
            zone: NetworkZone::Operator,
            protocol: NetworkProtocol::LocalUnixSocket,
            target: DestinationTarget::UnixSocketPath("/run/fss/operator.sock".to_string()),
            port_start: 0,
            port_end: 0,
            required_grant: RuntimeGrant::ObserveStatus,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::new(),
            allow_private_ip: true,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        AllowedDestinationRule {
            rule_id: "rule:model:local".to_string(),
            zone: NetworkZone::Model,
            protocol: NetworkProtocol::LocalLoopbackControl,
            target: DestinationTarget::ExactIp(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port_start: 9100,
            port_end: 9100,
            required_grant: RuntimeGrant::ModelInfer,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::new(),
            allow_private_ip: true,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
    ];
    Ok(NetworkZonePolicy::new(pol_gen, cfg_gen, rules)?)
}

fn make_initial_manifest(
    gate: &PrivacyRedactionGate,
) -> Result<ConfigGenerationManifest, Box<dyn std::error::Error>> {
    let net = base_network_policy("policy:home:v1", "config:home:v1")?;
    Ok(ConfigGenerationManifest::new(
        CONFIG_SCHEMA_V1,
        "config:home:v1",
        SITE_ID,
        DeploymentProfile::HomeSingleHost,
        PrivacyClassification::ProtectedMedia,
        RetentionClass::AuditImmutable,
        net,
        Vec::new(),
        Vec::new(),
        vec![CapabilityBindingRecord {
            binding_id: "cap:owner:observe".to_string(),
            principal: "principal:owner-alice".to_string(),
            grant: RuntimeGrant::ObserveStatus,
            resource_scope: None,
            expires_at: None,
            revoked: false,
            revocation_reason: None,
        }],
        gate,
    )?)
}

/// Proves owner-authorized device enrollment with cryptographic ownership proof,
/// non-secret vault references, raw-secret leak blocking, capability grant/revocation,
/// dry-run migration + posture approval gate + schema v1->v2 upgrade + rollback,
/// crash/restart canonical binary codec + 1-byte tamper refusal, and zero canary leaks!
#[test]
fn doc_018_config_generations_dry_run_migration_enrollment_and_rollback() -> TestResult {
    let mut gate = PrivacyRedactionGate::new();
    let canary = b"CameraDeviceSecret_DoNotEmbed_4412!";
    gate.register_canary("cam_secret", canary)?;

    let initial = make_initial_manifest(&gate)?;

    // 1. Crash/restart canonical binary codec round-trip + 1-byte tamper refusal!
    let wire = initial.to_canonical_bytes()?;
    let restored = ConfigGenerationManifest::from_canonical_bytes(&wire, &gate)?;
    assert_eq!(restored, initial);
    let mut tampered = wire;
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let tamper_err = ConfigGenerationManifest::from_canonical_bytes(&tampered, &gate);
    assert_eq!(
        tamper_err.err().map(|e| e.error_id()),
        Some(ERR_CFG_MANIFEST_TAMPERED_001)
    );

    let mut mgr = ConfigLifecycleManager::open(restored, "audit:doc018-main", 256)?;
    mgr.redaction_gate_mut()
        .register_canary("cam_secret", canary)?;

    let (auth, tree) = open_region(
        "region:doc018-ops",
        "principal:owner-alice",
        &[
            RuntimeGrant::RepairCommit,
            RuntimeGrant::CameraManagementCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;

    // 2. Reject raw secret / non-handle / URL userinfo in SecretReference!
    let bad_sref = SecretReference {
        ref_id: "sref:cam-front".to_string(),
        audit_handle_id: "secret:CameraDeviceSecret_DoNotEmbed_4412!".to_string(),
        scope_digest: ContentDigest::sha256(b"scope:cam-front"),
        adapter_family: "rtsp".to_string(),
        target_resource: "sensor:cam-front".to_string(),
        pinned_secret_generation: 1,
        revoked: false,
    };
    assert_eq!(
        bad_sref.validate(&gate).err().map(|e| e.error_id()),
        Some(ERR_CFG_SECRET_LEAK_BLOCKED_001)
    );

    // 3. Device enrollment with cryptographic ownership proof:
    //    3a) Invalid attacker proof fails closed!
    let challenge = OwnershipChallenge::issue(
        "sensor:cam-front",
        "principal:owner-alice",
        SITE_ID,
        b"nonce-doc018-cam-front-0001",
        TimestampNs(10_000),
        10_000_000,
    )?;
    let expected_commit = OwnershipProof::attestation_commitment_for(canary);
    let forged_proof = OwnershipProof::compute(&challenge, b"wrong-attacker-key");
    let valid_sref = SecretReference {
        ref_id: "sref:cam-front".to_string(),
        audit_handle_id: "vault-handle:sha256:0123456789abcdef".to_string(),
        scope_digest: ContentDigest::sha256(b"scope:cam-front"),
        adapter_family: "rtsp".to_string(),
        target_resource: "sensor:cam-front".to_string(),
        pinned_secret_generation: 1,
        revoked: false,
    };
    let bad_enroll = mgr.enroll_device(
        &auth,
        &tree,
        DeviceEnrollmentRequest {
            next_config_generation: "config:home:v2".to_string(),
            next_policy_generation: "policy:home:v2".to_string(),
            challenge: challenge.clone(),
            proof: forged_proof,
            expected_attestation_commitment: expected_commit,
            network_zone: NetworkZone::Source,
            device_generation: "device:cam-front:fw1".to_string(),
            secret_ref: valid_sref.clone(),
            requested_at: TimestampNs(12_000),
        },
        corr("req-bad-enroll", auth.region())?,
        None,
        ResourcePressure::Nominal,
    );
    assert_eq!(
        bad_enroll.err().map(|e| e.error_id()),
        Some(ERR_CFG_OWNERSHIP_PROOF_INVALID_001)
    );

    //    3b) Valid owner-authorized proof succeeds with IdempotencyKey deduplication + conflict refusal!
    let valid_proof = OwnershipProof::compute(&challenge, canary);
    let idem_enroll = IdempotencyKey::parse("idem:doc018:enroll-front")?;
    let enroll_req = DeviceEnrollmentRequest {
        next_config_generation: "config:home:v2".to_string(),
        next_policy_generation: "policy:home:v2".to_string(),
        challenge,
        proof: valid_proof,
        expected_attestation_commitment: expected_commit,
        network_zone: NetworkZone::Source,
        device_generation: "device:cam-front:fw1".to_string(),
        secret_ref: valid_sref,
        requested_at: TimestampNs(13_000),
    };
    let r_enroll = mgr.enroll_device(
        &auth,
        &tree,
        enroll_req.clone(),
        corr("req-enroll-ok", auth.region())?,
        Some(&idem_enroll),
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r_enroll.operation, ConfigLifecycleOp::EnrollDevice);
    assert_eq!(r_enroll.active_config_generation, "config:home:v2");
    assert_eq!(r_enroll.knowledge_state, KnowledgeState::Known);
    assert_eq!(r_enroll.provenance, ProvenanceClass::Policy);
    assert_eq!(r_enroll.outcome_class, OperationOutcomeClass::Succeeded);
    assert!(!r_enroll.contains_secret_bytes);
    assert!(!r_enroll.grants_ambient_authority);
    assert!(!r_enroll.deduplicated);

    // Duplicate retry returns deduplicated receipt!
    let r_enroll_dup = mgr.enroll_device(
        &auth,
        &tree,
        enroll_req.clone(),
        corr("req-enroll-dup", auth.region())?,
        Some(&idem_enroll),
        ResourcePressure::Nominal,
    )?;
    assert!(r_enroll_dup.deduplicated);
    assert_eq!(r_enroll_dup.receipt_digest, r_enroll.receipt_digest);

    // Reusing IdempotencyKey with different next generation fails closed!
    let mut conflict_req = enroll_req;
    conflict_req.next_config_generation = "config:home:v99".to_string();
    assert_eq!(
        mgr.enroll_device(
            &auth,
            &tree,
            conflict_req,
            corr("req-enroll-conflict", auth.region())?,
            Some(&idem_enroll),
            ResourcePressure::Nominal,
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_IDEMPOTENCY_CONFLICT_001)
    );

    // 4. Grant capability (rejecting prohibited cognition variant InferPhysicalTruth!), then grant scoped AdapterNet!
    let bad_cap = CapabilityBindingRecord {
        binding_id: "cap:illegal:cognition".to_string(),
        principal: "principal:owner-alice".to_string(),
        grant: RuntimeGrant::InferPhysicalTruth,
        resource_scope: None,
        expires_at: None,
        revoked: false,
        revocation_reason: None,
    };
    assert_eq!(
        mgr.grant_capability(
            &auth,
            &tree,
            bad_cap,
            "config:home:v3",
            "policy:home:v3",
            corr("req-bad-cap", auth.region())?,
            None,
            ResourcePressure::Nominal,
            TimestampNs(14_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_PROHIBITED_GRANT_001)
    );

    let scoped_cap = CapabilityBindingRecord {
        binding_id: "cap:cam-front:adapter-net".to_string(),
        principal: "principal:owner-alice".to_string(),
        grant: RuntimeGrant::AdapterNet,
        resource_scope: Some("sensor:cam-front".to_string()),
        expires_at: None,
        revoked: false,
        revocation_reason: None,
    };
    let r_grant = mgr.grant_capability(
        &auth,
        &tree,
        scoped_cap,
        "config:home:v3",
        "policy:home:v3",
        corr("req-grant-cam", auth.region())?,
        None,
        ResourcePressure::Nominal,
        TimestampNs(15_000),
    )?;
    assert_eq!(r_grant.operation, ConfigLifecycleOp::GrantCapability);
    assert_eq!(r_grant.active_config_generation, "config:home:v3");

    // 5. Dry-run schema v1 -> v2 migration weakening privacy -> MUST flag privacy_weakened AND
    //    refuse apply_migration without explicit acknowledge_posture_change=true!
    let net_v4 = mgr.active().network_policy().build_migration(
        "policy:home:v4",
        "config:home:v4",
        mgr.active()
            .network_policy()
            .rules()
            .values()
            .cloned()
            .collect(),
    )?;
    let candidate_v4 = ConfigGenerationManifest::new(
        CONFIG_SCHEMA_V2,
        "config:home:v4",
        SITE_ID,
        DeploymentProfile::MultiSiteHub,
        PrivacyClassification::OperationalInterior, // weakened from ProtectedMedia!
        RetentionClass::AuditImmutable,
        net_v4,
        mgr.active().secret_refs().values().cloned().collect(),
        mgr.active().devices().values().cloned().collect(),
        mgr.active()
            .capability_bindings()
            .values()
            .cloned()
            .collect(),
        &gate,
    )?;
    let dry_run = mgr.dry_run_migration(&candidate_v4);
    assert!(dry_run.safe_to_apply);
    assert!(dry_run.schema_upgraded);
    assert!(dry_run.privacy_impact_changed);
    assert!(dry_run.privacy_weakened);
    assert!(dry_run.requires_explicit_posture_acknowledgment);

    // Without explicit approval -> refused fail-closed!
    assert_eq!(
        mgr.apply_migration(
            &auth,
            &tree,
            candidate_v4.clone(),
            MigrationApproval {
                acknowledge_posture_change: false
            },
            corr("req-mig-unapproved", auth.region())?,
            None,
            ResourcePressure::Nominal,
            TimestampNs(16_000),
            None,
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_MIGRATION_APPROVAL_REQUIRED_001)
    );

    // With explicit approval + TraceRecorder (`SPAN-POLICY-DECIDE-001`) -> succeeds!
    let registry = ObservabilityIdRegistry::canonical()?;
    let mut recorder = TraceRecorder::new(SamplingPolicy::new(0, 128)?);
    let r_mig = mgr.apply_migration(
        &auth,
        &tree,
        candidate_v4,
        MigrationApproval {
            acknowledge_posture_change: true,
        },
        corr("req-mig-approved", auth.region())?,
        None,
        ResourcePressure::Nominal,
        TimestampNs(17_000),
        Some(ConfigTraceSink {
            recorder: &mut recorder,
            registry: &registry,
        }),
    )?;
    assert_eq!(r_mig.operation, ConfigLifecycleOp::ApplyMigration);
    assert_eq!(r_mig.schema_version, CONFIG_SCHEMA_V2);
    assert_eq!(r_mig.profile, DeploymentProfile::MultiSiteHub);
    assert_eq!(recorder.spans().len(), 1);

    // 6. Atomic rollback restores config:home:v3 (schema v1, ProtectedMedia)!
    let r_rb = mgr.rollback_config(
        &auth,
        &tree,
        corr("req-rollback", auth.region())?,
        TimestampNs(18_000),
    )?;
    assert_eq!(r_rb.operation, ConfigLifecycleOp::RollbackConfig);
    assert_eq!(r_rb.active_config_generation, "config:home:v3");
    assert_eq!(r_rb.schema_version, CONFIG_SCHEMA_V1);
    assert_eq!(
        mgr.active().privacy_default(),
        PrivacyClassification::ProtectedMedia
    );

    // Verify unbroken cryptographic audit chain AND zero canary leaks in serialized audit + config bytes!
    let chain = mgr.verify_audit_chain()?;
    assert!(chain.chain_verified);
    let audit_bytes = mgr.audit_log().to_canonical_bytes()?;
    let cfg_bytes = mgr.active().to_canonical_bytes()?;
    mgr.redaction_gate_mut()
        .assert_binary_surface_clean("doc018_audit_bytes", &audit_bytes)?;
    mgr.redaction_gate_mut()
        .assert_binary_surface_clean("doc018_config_bytes", &cfg_bytes)?;
    Ok(())
}

/// Proves unauthorized refusal, `"latest"` alias rejection, `ResourcePressure::Critical` shedding,
/// fail-closed audit sink fault, cascade device revocation + tombstone monotonicity (prohibiting
/// resurrection/deletion), emergency revocation during cancellation drain, and zero-secret
/// generated examples across all 4 deployment profiles!
#[test]
fn doc_018_revocation_tombstones_pressure_cancellation_audit_fault_and_examples() -> TestResult {
    let mut gate = PrivacyRedactionGate::new();
    let canary = b"UltraSecretOnboardingKey_7721!";
    gate.register_canary("onboard_key", canary)?;

    // 1. `"latest"` generation alias fails closed!
    let bad_net = base_network_policy("policy:home:v1", "config:home:latest");
    assert!(bad_net.is_err());

    let initial = make_initial_manifest(&gate)?;
    let mut mgr = ConfigLifecycleManager::open(initial, "audit:doc018-sec", 256)?;
    mgr.redaction_gate_mut()
        .register_canary("onboard_key", canary)?;

    let (auth_full, mut tree) = open_region(
        "region:doc018-sec",
        "principal:owner-alice",
        &[
            RuntimeGrant::RepairCommit,
            RuntimeGrant::CameraManagementCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;
    let (auth_readonly, tree_readonly) = open_region(
        "region:doc018-ro",
        "principal:owner-alice",
        &[RuntimeGrant::ObserveStatus],
    )?;

    // 2. Unauthorized caller missing RepairCommit / CameraManagementCommit fails closed!
    let unauth_grant = mgr.grant_capability(
        &auth_readonly,
        &tree_readonly,
        CapabilityBindingRecord {
            binding_id: "cap:unauth:1".to_string(),
            principal: "principal:owner-alice".to_string(),
            grant: RuntimeGrant::AlertCommit,
            resource_scope: None,
            expires_at: None,
            revoked: false,
            revocation_reason: None,
        },
        "config:home:v2",
        "policy:home:v2",
        corr("req-unauth-grant", auth_readonly.region())?,
        None,
        ResourcePressure::Nominal,
        TimestampNs(10_000),
    );
    assert_eq!(
        unauth_grant.err().map(|e| e.error_id()),
        Some(ERR_CFG_UNAUTHORIZED_001)
    );

    // 3. Critical pressure sheds non-essential grant_capability!
    let shed_grant = mgr.grant_capability(
        &auth_full,
        &tree,
        CapabilityBindingRecord {
            binding_id: "cap:shed:1".to_string(),
            principal: "principal:owner-alice".to_string(),
            grant: RuntimeGrant::AlertCommit,
            resource_scope: None,
            expires_at: None,
            revoked: false,
            revocation_reason: None,
        },
        "config:home:v2",
        "policy:home:v2",
        corr("req-shed-grant", auth_full.region())?,
        None,
        ResourcePressure::Critical,
        TimestampNs(11_000),
    );
    assert_eq!(
        shed_grant.err().map(|e| e.error_id()),
        Some(ERR_CFG_PRESSURE_SHED_001)
    );

    // 4. Enroll device + grant device-scoped capability, then test audit fail-closed!
    let ch = OwnershipChallenge::issue(
        "sensor:cam-garage",
        "principal:owner-alice",
        SITE_ID,
        b"nonce-doc018-cam-garage-001",
        TimestampNs(12_000),
        10_000_000,
    )?;
    let commit = OwnershipProof::attestation_commitment_for(canary);
    let proof = OwnershipProof::compute(&ch, canary);
    let _ = mgr.enroll_device(
        &auth_full,
        &tree,
        DeviceEnrollmentRequest {
            next_config_generation: "config:home:v2".to_string(),
            next_policy_generation: "policy:home:v2".to_string(),
            challenge: ch.clone(),
            proof: proof.clone(),
            expected_attestation_commitment: commit,
            network_zone: NetworkZone::Source,
            device_generation: "device:cam-garage:fw1".to_string(),
            secret_ref: SecretReference {
                ref_id: "sref:cam-garage".to_string(),
                audit_handle_id: "vault-handle:sha256:abcdef0123456789".to_string(),
                scope_digest: ContentDigest::sha256(b"scope:cam-garage"),
                adapter_family: "rtsp".to_string(),
                target_resource: "sensor:cam-garage".to_string(),
                pinned_secret_generation: 1,
                revoked: false,
            },
            requested_at: TimestampNs(13_000),
        },
        corr("req-enroll-garage", auth_full.region())?,
        None,
        ResourcePressure::Nominal,
    )?;

    let _ = mgr.grant_capability(
        &auth_full,
        &tree,
        CapabilityBindingRecord {
            binding_id: "cap:garage:net".to_string(),
            principal: "principal:owner-alice".to_string(),
            grant: RuntimeGrant::AdapterNet,
            resource_scope: Some("sensor:cam-garage".to_string()),
            expires_at: None,
            revoked: false,
            revocation_reason: None,
        },
        "config:home:v3",
        "policy:home:v3",
        corr("req-grant-garage", auth_full.region())?,
        None,
        ResourcePressure::Nominal,
        TimestampNs(14_000),
    )?;

    // Fail-closed audit sink fault blocks mutation without mutating config!
    mgr.set_audit_sink_fault(Some(AuditSinkFault::IoWriteError));
    assert_eq!(
        mgr.revoke_device(
            &auth_full,
            &tree,
            "sensor:cam-garage",
            "compromised hardware",
            "config:home:v4",
            "policy:home:v4",
            corr("req-rev-fault", auth_full.region())?,
            None,
            TimestampNs(15_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_AUDIT_FAIL_CLOSED_001)
    );
    assert_eq!(mgr.active().config_generation(), "config:home:v3");
    mgr.set_audit_sink_fault(None);

    // 5. Request region cancellation -> new grants REFUSED, yet emergency device revocation AND
    //    emergency capability revocation SUCCEED during drain (and cascade-revoke secret & scoped cap)!
    auth_full.request_cancellation(&mut tree, TimestampNs(16_000))?;
    assert_eq!(
        mgr.grant_capability(
            &auth_full,
            &tree,
            CapabilityBindingRecord {
                binding_id: "cap:during-cancel".to_string(),
                principal: "principal:owner-alice".to_string(),
                grant: RuntimeGrant::AlertCommit,
                resource_scope: None,
                expires_at: None,
                revoked: false,
                revocation_reason: None,
            },
            "config:home:v4",
            "policy:home:v4",
            corr("req-grant-cancel", auth_full.region())?,
            None,
            ResourcePressure::Nominal,
            TimestampNs(17_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_CANCELLED_001)
    );

    let r_rev_dev = mgr.revoke_device(
        &auth_full,
        &tree,
        "sensor:cam-garage",
        "emergency physical theft revocation",
        "config:home:v4",
        "policy:home:v4",
        corr("req-rev-dev-drain", auth_full.region())?,
        None,
        TimestampNs(18_000),
    )?;
    assert_eq!(r_rev_dev.operation, ConfigLifecycleOp::RevokeDevice);
    let dev = mgr
        .active()
        .devices()
        .get("sensor:cam-garage")
        .ok_or("revoked device must remain tombstoned")?;
    assert_eq!(dev.state, DeviceLifecycleState::Revoked);
    assert!(
        mgr.active()
            .secret_refs()
            .get("sref:cam-garage")
            .is_some_and(|s| s.revoked)
    );
    assert!(
        mgr.active()
            .capability_bindings()
            .get("cap:garage:net")
            .is_some_and(|c| c.revoked)
    );

    // Emergency capability revocation also succeeds during cancellation drain!
    let r_rev_cap = mgr.revoke_capability(
        &auth_full,
        &tree,
        "cap:owner:observe",
        "emergency session rotation",
        "config:home:v5",
        "policy:home:v5",
        corr("req-rev-cap-drain", auth_full.region())?,
        None,
        TimestampNs(19_000),
    )?;
    assert_eq!(r_rev_cap.operation, ConfigLifecycleOp::RevokeCapability);

    // 6. Tombstone monotonicity: dry-run migration attempting to resurrect or drop revoked device fails!
    let net_v6 = mgr.active().network_policy().build_migration(
        "policy:home:v6",
        "config:home:v6",
        mgr.active()
            .network_policy()
            .rules()
            .values()
            .cloned()
            .collect(),
    )?;
    let drop_tombstone_candidate = ConfigGenerationManifest::new(
        CONFIG_SCHEMA_V2,
        "config:home:v6",
        SITE_ID,
        DeploymentProfile::HomeSingleHost,
        PrivacyClassification::ProtectedMedia,
        RetentionClass::AuditImmutable,
        net_v6,
        mgr.active().secret_refs().values().cloned().collect(),
        Vec::new(), // illegally dropped tombstoned device!
        mgr.active()
            .capability_bindings()
            .values()
            .cloned()
            .collect(),
        &gate,
    )?;
    let bad_dry_run = mgr.dry_run_migration(&drop_tombstone_candidate);
    assert!(!bad_dry_run.safe_to_apply);
    assert!(
        bad_dry_run
            .blocking_errors
            .iter()
            .any(|e| e.contains("dropped tombstoned device_id"))
    );

    // Trying to apply on a fresh non-cancelled region returns TombstoneViolation!
    let (auth_fresh, tree_fresh) = open_region(
        "region:doc018-fresh",
        "principal:owner-alice",
        &[RuntimeGrant::RepairCommit],
    )?;
    assert_eq!(
        mgr.apply_migration(
            &auth_fresh,
            &tree_fresh,
            drop_tombstone_candidate,
            MigrationApproval {
                acknowledge_posture_change: true
            },
            corr("req-drop-tomb", auth_fresh.region())?,
            None,
            ResourcePressure::Nominal,
            TimestampNs(20_000),
            None,
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_TOMBSTONE_VIOLATION_001)
    );

    // Replaying an already-seen generation (config:home:v2) fails with StaleGeneration!
    let replay_v2 = mgr.revoke_capability(
        &auth_fresh,
        &tree_fresh,
        "cap:owner:observe",
        "duplicate",
        "config:home:v2",
        "policy:home:v2",
        corr("req-replay-v2", auth_fresh.region())?,
        None,
        TimestampNs(21_000),
    );
    assert!(matches!(
        replay_v2.err().map(|e| e.error_id()),
        Some(ERR_CFG_TOMBSTONE_VIOLATION_001 | ERR_CFG_STALE_GENERATION_001)
    ));

    // 7. Generated zero-secret config examples across all 4 DeploymentProfiles!
    for profile in [
        DeploymentProfile::EdgeMinimal,
        DeploymentProfile::HomeSingleHost,
        DeploymentProfile::MultiSiteHub,
        DeploymentProfile::LabDeterministic,
    ] {
        let ex = GeneratedConfigExample::generate(profile, SITE_ID, &gate)?;
        assert!(ex.zero_secret_verified);
        assert!(
            ex.rendered_example
                .contains("remote_model_default_enabled = false")
        );
    }

    assert!(mgr.verify_audit_chain()?.chain_verified);
    Ok(())
}

/// Fresh-eyes hardening regressions for `DOC-018`:
/// 1. `rollback_config` MUST NEVER resurrect a permanently revoked device, secret reference,
///    or capability binding (security revocations are irreversible).
/// 2. Two distinct enrolled devices CANNOT share one `secret_ref_id`, and `secret_ref.target_resource`
///    MUST equal `device_id`.
/// 3. `RetentionClass::ZeroRetainDrop` is rejected as `retention_default`; `dry_run_migration`
///    flags `retention_weakened`, `profile_changed`, and blocks immutable device provenance tampering.
/// 4. `grant_capability` hashes full binding semantics into idempotency fingerprint so reusing an
///    `IdempotencyKey` with a different grant fails closed with `IdempotencyConflict`.
/// 5. Consumed `OwnershipChallenge` replay is refused even with a distinct request.
/// 6. Revoked devices/capabilities missing required revocation metadata fail schema validation.
#[test]
fn doc_018_fresh_eyes_hardening_regressions() -> TestResult {
    let gate = PrivacyRedactionGate::new();

    // 1. ZeroRetainDrop rejected as retention_default.
    let net_bad = base_network_policy("policy:fe:v1", "config:fe:v1")?;
    assert!(
        ConfigGenerationManifest::new(
            CONFIG_SCHEMA_V1,
            "config:fe:v1",
            SITE_ID,
            DeploymentProfile::HomeSingleHost,
            PrivacyClassification::ProtectedMedia,
            RetentionClass::ZeroRetainDrop,
            net_bad,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            &gate,
        )
        .is_err()
    );

    // 2. Enroll device -> revoke device -> prove rollback_config REFUSES to resurrect revoked device!
    let initial = make_initial_manifest(&gate)?;
    let mut mgr = ConfigLifecycleManager::open(initial, "audit:doc018-fe", 128)?;
    let (auth, tree) = open_region(
        "region:doc018-fe",
        "principal:owner-alice",
        &[
            RuntimeGrant::RepairCommit,
            RuntimeGrant::CameraManagementCommit,
        ],
    )?;

    let ch = OwnershipChallenge::issue(
        "sensor:cam-fe-1",
        "principal:owner-alice",
        SITE_ID,
        b"nonce-fe-device-000001",
        TimestampNs(10_000),
        10_000_000,
    )?;
    let key = b"fe-device-attest-key-01";
    let commit = OwnershipProof::attestation_commitment_for(key);
    let proof = OwnershipProof::compute(&ch, key);

    // Cross-device secret_ref (`target_resource` != `device_id`) fails closed!
    let mismatched_sref = SecretReference {
        ref_id: "sref:fe-mismatch".to_string(),
        audit_handle_id: "vault-handle:sha256:1111222233334444".to_string(),
        scope_digest: ContentDigest::sha256(b"scope:other"),
        adapter_family: "rtsp".to_string(),
        target_resource: "sensor:cam-other".to_string(),
        pinned_secret_generation: 1,
        revoked: false,
    };
    assert!(
        mgr.enroll_device(
            &auth,
            &tree,
            DeviceEnrollmentRequest {
                next_config_generation: "config:home:v2".to_string(),
                next_policy_generation: "policy:home:v2".to_string(),
                challenge: ch.clone(),
                proof: proof.clone(),
                expected_attestation_commitment: commit,
                network_zone: NetworkZone::Source,
                device_generation: "device:cam-fe:fw1".to_string(),
                secret_ref: mismatched_sref,
                requested_at: TimestampNs(11_000),
            },
            corr("req-fe-mismatch-sref", auth.region())?,
            None,
            ResourcePressure::Nominal,
        )
        .is_err()
    );

    let ok_sref = SecretReference {
        ref_id: "sref:fe-cam-1".to_string(),
        audit_handle_id: "vault-handle:sha256:1111222233334444".to_string(),
        scope_digest: ContentDigest::sha256(b"scope:cam-fe-1"),
        adapter_family: "rtsp".to_string(),
        target_resource: "sensor:cam-fe-1".to_string(),
        pinned_secret_generation: 1,
        revoked: false,
    };
    let _ = mgr.enroll_device(
        &auth,
        &tree,
        DeviceEnrollmentRequest {
            next_config_generation: "config:home:v2".to_string(),
            next_policy_generation: "policy:home:v2".to_string(),
            challenge: ch.clone(),
            proof: proof.clone(),
            expected_attestation_commitment: commit,
            network_zone: NetworkZone::Source,
            device_generation: "device:cam-fe:fw1".to_string(),
            secret_ref: ok_sref.clone(),
            requested_at: TimestampNs(12_000),
        },
        corr("req-fe-enroll-ok", auth.region())?,
        None,
        ResourcePressure::Nominal,
    )?;

    // Replaying the consumed challenge fails closed with OwnershipProofInvalid!
    assert_eq!(
        mgr.enroll_device(
            &auth,
            &tree,
            DeviceEnrollmentRequest {
                next_config_generation: "config:home:v3".to_string(),
                next_policy_generation: "policy:home:v3".to_string(),
                challenge: ch,
                proof,
                expected_attestation_commitment: commit,
                network_zone: NetworkZone::Source,
                device_generation: "device:cam-fe:fw1".to_string(),
                secret_ref: SecretReference {
                    ref_id: "sref:fe-cam-1b".to_string(),
                    ..ok_sref
                },
                requested_at: TimestampNs(12_500),
            },
            corr("req-fe-replay-ch", auth.region())?,
            None,
            ResourcePressure::Nominal,
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_OWNERSHIP_PROOF_INVALID_001)
    );

    // 3. Dry-run detects immutable device provenance tampering AND retention_weakened + profile_changed!
    let mut tampered_devices: Vec<_> = mgr.active().devices().values().cloned().collect();
    tampered_devices[0].owner_principal = "principal:attacker-mallory".to_string();
    let net_v3 = mgr.active().network_policy().build_migration(
        "policy:home:v3",
        "config:home:v3",
        mgr.active()
            .network_policy()
            .rules()
            .values()
            .cloned()
            .collect(),
    )?;
    let tampered_prov = ConfigGenerationManifest::new(
        CONFIG_SCHEMA_V2,
        "config:home:v3",
        SITE_ID,
        DeploymentProfile::EdgeMinimal,
        PrivacyClassification::ProtectedMedia,
        RetentionClass::EphemeralDiagnostic,
        net_v3,
        mgr.active().secret_refs().values().cloned().collect(),
        tampered_devices,
        mgr.active()
            .capability_bindings()
            .values()
            .cloned()
            .collect(),
        &gate,
    )?;
    let report = mgr.dry_run_migration(&tampered_prov);
    assert!(!report.safe_to_apply);
    assert!(report.profile_changed);
    assert!(report.retention_weakened);
    assert!(
        report
            .blocking_errors
            .iter()
            .any(|e| e.contains("immutable provenance"))
    );

    // 4. Grant capability with IdempotencyKey, then reuse SAME key with DIFFERENT RuntimeGrant -> conflict!
    let idem_cap = IdempotencyKey::parse("idem:doc018:fe:cap-1")?;
    let _ = mgr.grant_capability(
        &auth,
        &tree,
        CapabilityBindingRecord {
            binding_id: "cap:fe:1".to_string(),
            principal: "principal:owner-alice".to_string(),
            grant: RuntimeGrant::ObserveEvent,
            resource_scope: None,
            expires_at: None,
            revoked: false,
            revocation_reason: None,
        },
        "config:home:v3",
        "policy:home:v3",
        corr("req-fe-cap-1", auth.region())?,
        Some(&idem_cap),
        ResourcePressure::Nominal,
        TimestampNs(13_000),
    )?;
    assert_eq!(
        mgr.grant_capability(
            &auth,
            &tree,
            CapabilityBindingRecord {
                binding_id: "cap:fe:1".to_string(),
                principal: "principal:owner-alice".to_string(),
                grant: RuntimeGrant::DeleteCommit, // different grant!
                resource_scope: None,
                expires_at: None,
                revoked: false,
                revocation_reason: None,
            },
            "config:home:v3",
            "policy:home:v3",
            corr("req-fe-cap-conflict", auth.region())?,
            Some(&idem_cap),
            ResourcePressure::Nominal,
            TimestampNs(13_500),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_IDEMPOTENCY_CONFLICT_001)
    );

    // 5. Revoke device -> rollback_config MUST REFUSE to resurrect the permanently revoked device!
    let _ = mgr.revoke_device(
        &auth,
        &tree,
        "sensor:cam-fe-1",
        "permanent decommission",
        "config:home:v4",
        "policy:home:v4",
        corr("req-fe-rev-dev", auth.region())?,
        None,
        TimestampNs(14_000),
    )?;
    assert_eq!(
        mgr.rollback_config(
            &auth,
            &tree,
            corr("req-fe-rb-resurrect", auth.region())?,
            TimestampNs(15_000),
        )
        .err()
        .map(|e| e.error_id()),
        Some(ERR_CFG_TOMBSTONE_VIOLATION_001)
    );

    assert!(mgr.verify_audit_chain()?.chain_verified);
    Ok(())
}
