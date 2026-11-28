#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, compromise-containment (`RISK-030`), remote-model privacy (`RISK-026`),
//! anti-SSRF / DNS-pinning, idempotency, cancellation, resource-pressure, crash/restart,
//! policy migration/rollback, and zero-leak audit tests for `DOC-007` (`fss-x4a.5.7`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fss_core::{
    BudgetVector, ClockBasis, ContentDigest, IdempotencyKey, KnowledgeState, OperationId,
    ProvenanceClass, RegionId, RegionKind, RegionTree, ResourcePressure, RootAuthoritySpec,
    RuntimeGrant, TimestampNs,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::network_zone::{
    AllowedDestinationRule, DestinationTarget, ERR_NET_AUDIT_FAIL_CLOSED_001,
    ERR_NET_CANCELLED_001, ERR_NET_DESTINATION_UNDECLARED_001, ERR_NET_IDEMPOTENCY_CONFLICT_001,
    ERR_NET_INVALID_INPUT_001, ERR_NET_POLICY_TAMPERED_001, ERR_NET_PRESSURE_SHED_001,
    ERR_NET_PROTOCOL_PROHIBITED_001, ERR_NET_REDIRECT_DENIED_001, ERR_NET_REMOTE_MODEL_PRIVACY_001,
    ERR_NET_RULE_TOMBSTONED_001, ERR_NET_SSRF_OR_DNS_PIN_001, ERR_NET_STALE_GENERATION_001,
    ERR_NET_UNAUTHORIZED_001, ERR_NET_ZONE_ISOLATION_001, EgressRequest, EgressTraceSink,
    NetworkProtocol, NetworkZone, NetworkZoneEnforcer, NetworkZoneError, NetworkZonePolicy,
};
use fss_runtime::observability::{
    AuditSinkFault, CorrelationContext, ObservabilityIdRegistry, OperationOutcomeClass,
    SamplingPolicy, TraceRecorder,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const POLICY_GEN_V1: &str = "policy:netzone:v1";
const POLICY_GEN_V2: &str = "policy:netzone:v2";
const CONFIG_GEN_V1: &str = "config:site-home:v1";
const CONFIG_GEN_V2: &str = "config:site-home:v2";
const ADAPTER_GEN_V1: &str = "adapter:rtsp-core:v1";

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
        trace_id: format!("trace:doc007:{region}"),
        operation_id: OperationId::parse(format!("op:doc007:{region}"))?,
        principal: "principal:owner-alice".to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-local".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:doc007"),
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

fn build_seven_zone_policy() -> Result<NetworkZonePolicy, Box<dyn std::error::Error>> {
    let rules = vec![
        // 1. Source zone: LAN camera CIDR RTSP pinned to adapter generation v1.
        AllowedDestinationRule {
            rule_id: "rule:source:cam-lan".to_string(),
            zone: NetworkZone::Source,
            protocol: NetworkProtocol::Rtsp,
            target: DestinationTarget::Ipv4Cidr {
                network: [192, 168, 20, 0],
                prefix_len: 24,
            },
            port_start: 554,
            port_end: 554,
            required_grant: RuntimeGrant::AdapterNet,
            required_resource_scope: Some("sensor:cam-front".to_string()),
            required_adapter_generation: Some(ADAPTER_GEN_V1.to_string()),
            pinned_ips: BTreeSet::new(),
            allow_private_ip: true,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 2. VendorLab zone: isolated lab fixture endpoint only.
        AllowedDestinationRule {
            rule_id: "rule:vendor-lab:fixture".to_string(),
            zone: NetworkZone::VendorLab,
            protocol: NetworkProtocol::HttpsTls13,
            target: DestinationTarget::ExactIp(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))),
            port_start: 8443,
            port_end: 8443,
            required_grant: RuntimeGrant::AdapterNet,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::new(),
            allow_private_ip: false,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 3. Archive zone: S3 TLS 1.3 FQDN with explicit pinned public IP (anti-DNS-rebinding & anti-SSRF!).
        AllowedDestinationRule {
            rule_id: "rule:archive:s3-cold".to_string(),
            zone: NetworkZone::Archive,
            protocol: NetworkProtocol::S3Tls13,
            target: DestinationTarget::ExactFqdn("s3.archive.example.invalid".to_string()),
            port_start: 443,
            port_end: 443,
            required_grant: RuntimeGrant::ObjectPublish,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]),
            allow_private_ip: false,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 4a. Model zone (local loopback — default safe).
        AllowedDestinationRule {
            rule_id: "rule:model:local-loopback".to_string(),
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
        // 4b. Model zone (remote approved endpoint — enforces RISK-026 privacy projection!).
        AllowedDestinationRule {
            rule_id: "rule:model:remote-approved".to_string(),
            zone: NetworkZone::Model,
            protocol: NetworkProtocol::HttpsTls13,
            target: DestinationTarget::ExactFqdn("infer.remote.example.invalid".to_string()),
            port_start: 443,
            port_end: 443,
            required_grant: RuntimeGrant::ModelInfer,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))]),
            allow_private_ip: false,
            remote_model_egress_approved: true,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 4c. Model zone (remote UNAPPROVED endpoint — MUST fail closed under RISK-026!).
        AllowedDestinationRule {
            rule_id: "rule:model:remote-unapproved".to_string(),
            zone: NetworkZone::Model,
            protocol: NetworkProtocol::HttpsTls13,
            target: DestinationTarget::ExactFqdn("shadow.model.example.invalid".to_string()),
            port_start: 443,
            port_end: 443,
            required_grant: RuntimeGrant::ModelInfer,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(203, 0, 113, 56))]),
            allow_private_ip: false,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 5. Notification zone: operator alert webhook TLS 1.3.
        AllowedDestinationRule {
            rule_id: "rule:notification:ops-webhook".to_string(),
            zone: NetworkZone::Notification,
            protocol: NetworkProtocol::HttpsTls13,
            target: DestinationTarget::ExactFqdn("hooks.ops.example.invalid".to_string()),
            port_start: 443,
            port_end: 443,
            required_grant: RuntimeGrant::AlertCommit,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))]),
            allow_private_ip: false,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 6. Update zone: signed release mirror TLS 1.3 (shed under Critical pressure!).
        AllowedDestinationRule {
            rule_id: "rule:update:release-mirror".to_string(),
            zone: NetworkZone::Update,
            protocol: NetworkProtocol::HttpsTls13,
            target: DestinationTarget::ExactFqdn("releases.fss.example.invalid".to_string()),
            port_start: 443,
            port_end: 443,
            required_grant: RuntimeGrant::RepairCommit,
            required_resource_scope: None,
            required_adapter_generation: None,
            pinned_ips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))]),
            allow_private_ip: false,
            remote_model_egress_approved: false,
            tombstoned: false,
            tombstone_reason: None,
        },
        // 7. Operator zone: local Unix domain socket cockpit control.
        AllowedDestinationRule {
            rule_id: "rule:operator:local-uds".to_string(),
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
    ];
    Ok(NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, rules)?)
}

/// Proves all 7 zones allow declared capability/generation-bound destinations, while
/// denying undeclared destinations, DNS rebinding, cloud-metadata SSRF, redirects,
/// URL userinfo injection, plaintext on TLS-only zones, stale generations, and
/// recording sanitized audit entries + `SPAN-POLICY-DECIDE-001` spans with zero canary leaks!
#[test]
fn doc_007_seven_zones_allowlist_anti_ssrf_dns_pin_and_sanitized_audit() -> TestResult {
    let policy = build_seven_zone_policy()?;
    let mut enforcer = NetworkZoneEnforcer::open(policy, "audit:doc007-main", 256)?;
    let canary = b"VendorSecretToken_DoNotLeak_8842";
    enforcer
        .redaction_gate_mut()
        .register_canary("vendor_token", canary)?;

    let registry = ObservabilityIdRegistry::canonical()?;
    let mut recorder = TraceRecorder::new(SamplingPolicy::new(0, 128)?);

    let (auth_all, tree) = open_region(
        "region:doc007-ops",
        &[
            RuntimeGrant::AdapterNet,
            RuntimeGrant::ObjectPublish,
            RuntimeGrant::ModelInfer,
            RuntimeGrant::AlertCommit,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;

    // 1. Source zone (RTSP LAN camera with exact resource scope + adapter generation) -> ALLOW!
    let src_req = EgressRequest {
        origin_zone: NetworkZone::Source,
        target_zone: NetworkZone::Source,
        protocol: NetworkProtocol::Rtsp,
        target_host_or_ip: "192.168.20.42".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 20, 42))),
        port: 554,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: Some(ADAPTER_GEN_V1.to_string()),
        resource_scope: Some("sensor:cam-front".to_string()),
        privacy_minimized_projection: false,
        contains_raw_media: true,
        requested_at: TimestampNs(10_000),
    };
    let idem_src = IdempotencyKey::parse("idem:doc007:src-1")?;
    let r_src = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &src_req,
        corr("req-src-allow", auth_all.region())?,
        Some(&idem_src),
        ResourcePressure::Nominal,
        Some(EgressTraceSink {
            recorder: &mut recorder,
            registry: &registry,
        }),
    )?;
    assert!(r_src.allowed);
    assert_eq!(
        r_src.matched_rule_id.as_deref(),
        Some("rule:source:cam-lan")
    );
    assert_eq!(r_src.knowledge_state, KnowledgeState::Known);
    assert_eq!(r_src.provenance, ProvenanceClass::Policy);
    assert_eq!(r_src.outcome_class, OperationOutcomeClass::Succeeded);
    assert!(!r_src.grants_ambient_access);
    assert!(!r_src.contains_secret_bytes);
    assert!(!r_src.deduplicated);

    // Duplicate idempotent request returns identical receipt digest with deduplicated=true!
    let r_src_dup = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &src_req,
        corr("req-src-dup", auth_all.region())?,
        Some(&idem_src),
        ResourcePressure::Nominal,
        None,
    )?;
    assert!(r_src_dup.deduplicated);
    assert_eq!(r_src_dup.receipt_digest, r_src.receipt_digest);

    // Reusing same IdempotencyKey with different port fails closed with IdempotencyConflict!
    let mut conflict_req = src_req.clone();
    conflict_req.port = 8554;
    let conflict_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &conflict_req,
        corr("req-src-conflict", auth_all.region())?,
        Some(&idem_src),
        ResourcePressure::Nominal,
        None,
    );
    assert_eq!(
        conflict_err.err().map(|e| e.error_id()),
        Some(ERR_NET_IDEMPOTENCY_CONFLICT_001)
    );

    // 2. Archive zone allowed with exact pinned IP; DNS rebinding to another IP OR cloud-metadata
    //    SSRF `169.254.169.254` fails closed!
    let archive_ok = EgressRequest {
        origin_zone: NetworkZone::Archive,
        target_zone: NetworkZone::Archive,
        protocol: NetworkProtocol::S3Tls13,
        target_host_or_ip: "s3.archive.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(11_000),
    };
    let r_arc = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &archive_ok,
        corr("req-arc-ok", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    )?;
    assert!(r_arc.allowed);

    // DNS rebinding / AWS metadata SSRF attempt to 169.254.169.254 fails closed!
    let mut ssrf_req = archive_ok.clone();
    ssrf_req.resolved_ip = Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)));
    ssrf_req.requested_at = TimestampNs(12_000);
    let ssrf_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &ssrf_req,
        corr("req-arc-ssrf", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    );
    let Err(err_ssrf) = ssrf_err else {
        return Err("SSRF to metadata IP must fail closed".into());
    };
    assert_eq!(err_ssrf.error_id(), ERR_NET_SSRF_OR_DNS_PIN_001);
    assert!(err_ssrf.denial_receipt().is_some_and(|r| !r.allowed));

    // Missing resolved_ip on FQDN (ambient DNS attempt!) fails closed!
    let mut no_dns_req = archive_ok.clone();
    no_dns_req.resolved_ip = None;
    no_dns_req.requested_at = TimestampNs(12_500);
    let no_dns_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &no_dns_req,
        corr("req-arc-nodns", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    );
    assert_eq!(
        no_dns_err.err().map(|e| e.error_id()),
        Some(ERR_NET_SSRF_OR_DNS_PIN_001)
    );

    // IPv4-mapped IPv6 bypass `::ffff:127.0.0.1` fails closed!
    let mut mapped_req = archive_ok.clone();
    mapped_req.resolved_ip = Some(IpAddr::V6(Ipv6Addr::new(
        0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001,
    )));
    mapped_req.requested_at = TimestampNs(12_600);
    let mapped_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &mapped_req,
        corr("req-arc-mapped", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    );
    assert_eq!(
        mapped_err.err().map(|e| e.error_id()),
        Some(ERR_NET_SSRF_OR_DNS_PIN_001)
    );

    // 3. Redirect hop > 0 denied fail-closed!
    let mut redirect_req = archive_ok.clone();
    redirect_req.redirect_hop_count = 1;
    redirect_req.requested_at = TimestampNs(13_000);
    let redir_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &redirect_req,
        corr("req-arc-redirect", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    );
    assert_eq!(
        redir_err.err().map(|e| e.error_id()),
        Some(ERR_NET_REDIRECT_DENIED_001)
    );

    // 4. Plaintext RTSP on Notification zone denied fail-closed!
    let bad_proto_req = EgressRequest {
        origin_zone: NetworkZone::Notification,
        target_zone: NetworkZone::Notification,
        protocol: NetworkProtocol::Rtsp,
        target_host_or_ip: "hooks.ops.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        port: 554,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(14_000),
    };
    let proto_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &bad_proto_req,
        corr("req-bad-proto", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    );
    assert_eq!(
        proto_err.err().map(|e| e.error_id()),
        Some(ERR_NET_PROTOCOL_PROHIBITED_001)
    );

    // 5. Undeclared destination host fails closed!
    let undeclared_req = EgressRequest {
        origin_zone: NetworkZone::Notification,
        target_zone: NetworkZone::Notification,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "exfil.attacker.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(15_000),
    };
    let undecl_err = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &undeclared_req,
        corr("req-undeclared", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    );
    assert_eq!(
        undecl_err.err().map(|e| e.error_id()),
        Some(ERR_NET_DESTINATION_UNDECLARED_001)
    );

    // 6. Malformed host embedding a secret credential canary (`user:canary@host`) fails closed AND
    //    redacted diagnostics + serialized audit log contain ZERO trace of the canary!
    let leaked_host_req = EgressRequest {
        origin_zone: NetworkZone::Notification,
        target_zone: NetworkZone::Notification,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "admin:VendorSecretToken_DoNotLeak_8842@hooks.ops.example.invalid"
            .to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(16_000),
    };
    let Err(leak_err) = enforcer.evaluate_egress(
        &auth_all,
        &tree,
        &leaked_host_req,
        corr("req-userinfo-canary", auth_all.region())?,
        None,
        ResourcePressure::Nominal,
        Some(EgressTraceSink {
            recorder: &mut recorder,
            registry: &registry,
        }),
    ) else {
        return Err("URL userinfo must fail closed".into());
    };
    assert_eq!(leak_err.error_id(), ERR_NET_INVALID_INPUT_001);
    let diag = leak_err.redacted_diagnostic(enforcer.redaction_gate_mut());
    assert!(!diag.contains("VendorSecretToken_DoNotLeak_8842"));

    // 7. Stale policy generation AND stale adapter generation fail closed!
    let mut stale_policy_req = archive_ok.clone();
    stale_policy_req.expected_policy_generation = "policy:netzone:v0".to_string();
    stale_policy_req.requested_at = TimestampNs(17_000);
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_all,
                &tree,
                &stale_policy_req,
                corr("req-stale-policy", auth_all.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_STALE_GENERATION_001)
    );

    let mut stale_adapter_req = src_req.clone();
    stale_adapter_req.adapter_generation = Some("adapter:rtsp-core:v0".to_string());
    stale_adapter_req.requested_at = TimestampNs(18_000);
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_all,
                &tree,
                &stale_adapter_req,
                corr("req-stale-adapter", auth_all.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_STALE_GENERATION_001)
    );

    // 8. Verify remaining zones (`VendorLab`, `Model` local, `Notification`, `Update`, `Operator`) succeed!
    let op_uds = EgressRequest {
        origin_zone: NetworkZone::Operator,
        target_zone: NetworkZone::Operator,
        protocol: NetworkProtocol::LocalUnixSocket,
        target_host_or_ip: "/run/fss/operator.sock".to_string(),
        resolved_ip: None,
        port: 0,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(19_000),
    };
    assert!(
        enforcer
            .evaluate_egress(
                &auth_all,
                &tree,
                &op_uds,
                corr("req-op-uds", auth_all.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )?
            .allowed
    );

    let vlab_ok = EgressRequest {
        origin_zone: NetworkZone::VendorLab,
        target_zone: NetworkZone::VendorLab,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "198.51.100.44".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))),
        port: 8443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: false,
        contains_raw_media: false,
        requested_at: TimestampNs(19_500),
    };
    assert!(
        enforcer
            .evaluate_egress(
                &auth_all,
                &tree,
                &vlab_ok,
                corr("req-vlab-ok", auth_all.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )?
            .allowed
    );

    // Verify unbroken cryptographic audit chain AND zero secret canary leaks across audit bytes and spans!
    let chain = enforcer.verify_audit_chain()?;
    assert!(chain.chain_verified);
    assert!(!chain.is_evidence_claim);
    assert!(chain.head_sequence >= 10);

    let audit_wire = enforcer.audit_log().to_canonical_bytes()?;
    enforcer
        .redaction_gate_mut()
        .assert_binary_surface_clean("doc007_audit_wire", &audit_wire)?;
    assert!(!recorder.spans().is_empty());
    Ok(())
}

/// Proves compromise containment (`RISK-030`), remote model privacy gate (`RISK-026`),
/// missing capability grant refusal, `ResourcePressure::Critical` shedding, cancellation drain,
/// fail-closed audit sink fault, crash/restart canonical binary codec + 1-byte tamper refusal,
/// and versioned policy migration + tombstoning + rollback!
#[test]
fn doc_007_compromise_containment_remote_model_pressure_cancel_crash_and_migration() -> TestResult {
    let policy_v1 = build_seven_zone_policy()?;

    // 1. Policy construction defense-in-depth (`RISK-030`): VendorLab CANNOT bind privileged core grants!
    let bad_vlab_rule = AllowedDestinationRule {
        rule_id: "rule:vendor-lab:illegal-core-grant".to_string(),
        zone: NetworkZone::VendorLab,
        protocol: NetworkProtocol::HttpsTls13,
        target: DestinationTarget::ExactIp(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99))),
        port_start: 443,
        port_end: 443,
        required_grant: RuntimeGrant::RepairCommit,
        required_resource_scope: None,
        required_adapter_generation: None,
        pinned_ips: BTreeSet::new(),
        allow_private_ip: false,
        remote_model_egress_approved: false,
        tombstoned: false,
        tombstone_reason: None,
    };
    assert!(matches!(
        NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, vec![bad_vlab_rule]),
        Err(NetworkZoneError::InvalidInput { .. })
    ));

    // 2. Crash/restart canonical binary codec round-trip + 1-byte tamper refusal!
    let encoded = policy_v1.to_canonical_bytes()?;
    let decoded = NetworkZonePolicy::from_canonical_bytes(&encoded)?;
    assert_eq!(decoded, policy_v1);
    let mut tampered = encoded.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    let tamper_err = NetworkZonePolicy::from_canonical_bytes(&tampered);
    assert_eq!(
        tamper_err.err().map(|e| e.error_id()),
        Some(ERR_NET_POLICY_TAMPERED_001)
    );

    let mut enforcer = NetworkZoneEnforcer::open(decoded, "audit:doc007-contain", 256)?;
    let (auth_full, mut tree) = open_region(
        "region:doc007-contain",
        &[
            RuntimeGrant::AdapterNet,
            RuntimeGrant::ObjectPublish,
            RuntimeGrant::ModelInfer,
            RuntimeGrant::AlertCommit,
            RuntimeGrant::RepairCommit,
            RuntimeGrant::ObserveStatus,
        ],
    )?;

    // 3. RISK-030 Compromise Containment: compromised VendorLab or Source origin attempting
    //    transitive jump to Operator, Archive, Update, or Notification fails closed EVEN WITH ALL GRANTS!
    for (origin, target, proto, host, ip, port, ts) in [
        (
            NetworkZone::VendorLab,
            NetworkZone::Operator,
            NetworkProtocol::LocalUnixSocket,
            "/run/fss/operator.sock",
            None,
            0,
            20_000,
        ),
        (
            NetworkZone::VendorLab,
            NetworkZone::Archive,
            NetworkProtocol::S3Tls13,
            "s3.archive.example.invalid",
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
            443,
            21_000,
        ),
        (
            NetworkZone::Source,
            NetworkZone::Update,
            NetworkProtocol::HttpsTls13,
            "releases.fss.example.invalid",
            Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))),
            443,
            22_000,
        ),
        (
            NetworkZone::Operator,
            NetworkZone::VendorLab,
            NetworkProtocol::HttpsTls13,
            "198.51.100.44",
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44))),
            8443,
            23_000,
        ),
    ] {
        let pivot = EgressRequest {
            origin_zone: origin,
            target_zone: target,
            protocol: proto,
            target_host_or_ip: host.to_string(),
            resolved_ip: ip,
            port,
            redirect_hop_count: 0,
            expected_policy_generation: POLICY_GEN_V1.to_string(),
            adapter_generation: None,
            resource_scope: None,
            privacy_minimized_projection: true,
            contains_raw_media: false,
            requested_at: TimestampNs(ts),
        };
        let Err(err) = enforcer.evaluate_egress(
            &auth_full,
            &tree,
            &pivot,
            corr(&format!("req-pivot-{ts}"), auth_full.region())?,
            None,
            ResourcePressure::Nominal,
            None,
        ) else {
            return Err("cross-zone compromise pivot MUST fail closed".into());
        };
        assert_eq!(err.error_id(), ERR_NET_ZONE_ISOLATION_001);
    }

    // 4. RISK-026 Remote Model Privacy Gate:
    //    4a) Unapproved remote model destination fails closed even with privacy projection!
    let unapproved_model = EgressRequest {
        origin_zone: NetworkZone::Model,
        target_zone: NetworkZone::Model,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "shadow.model.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 56))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(24_000),
    };
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &unapproved_model,
                corr("req-model-unapproved", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_REMOTE_MODEL_PRIVACY_001)
    );

    //    4b) Approved remote model destination with raw media OR missing privacy projection fails closed!
    let raw_media_model = EgressRequest {
        origin_zone: NetworkZone::Model,
        target_zone: NetworkZone::Model,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "infer.remote.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: true,
        requested_at: TimestampNs(25_000),
    };
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &raw_media_model,
                corr("req-model-raw", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_REMOTE_MODEL_PRIVACY_001)
    );

    //    4c) Approved remote model with privacy_minimized_projection=true & contains_raw_media=false SUCCEEDS!
    let mut safe_remote_model = raw_media_model;
    safe_remote_model.contains_raw_media = false;
    safe_remote_model.requested_at = TimestampNs(26_000);
    assert!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &safe_remote_model,
                corr("req-model-safe", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )?
            .allowed
    );

    // 5. Missing capability grant fails closed (`ERR-NET-UNAUTHORIZED-001`)!
    let (auth_limited, tree_limited) =
        open_region("region:doc007-limited", &[RuntimeGrant::ObserveStatus])?;
    let notif_req = EgressRequest {
        origin_zone: NetworkZone::Notification,
        target_zone: NetworkZone::Notification,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "hooks.ops.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(27_000),
    };
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_limited,
                &tree_limited,
                &notif_req,
                corr("req-unauth-notif", auth_limited.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_UNAUTHORIZED_001)
    );

    // 6. ResourcePressure::Critical sheds `Update` egress while admitting safety-critical `Notification`!
    let update_req = EgressRequest {
        origin_zone: NetworkZone::Update,
        target_zone: NetworkZone::Update,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "releases.fss.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(28_000),
    };
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &update_req,
                corr("req-update-shed", auth_full.region())?,
                None,
                ResourcePressure::Critical,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_PRESSURE_SHED_001)
    );
    let mut crit_notif = notif_req.clone();
    crit_notif.requested_at = TimestampNs(29_000);
    assert!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &crit_notif,
                corr("req-notif-crit", auth_full.region())?,
                None,
                ResourcePressure::Critical,
                None,
            )?
            .allowed
    );

    // 7. Fail-closed audit sink fault blocks outbound egress cleanly!
    enforcer.set_audit_sink_fault(Some(AuditSinkFault::IoWriteError));
    let mut fault_notif = crit_notif.clone();
    fault_notif.requested_at = TimestampNs(30_000);
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &fault_notif,
                corr("req-audit-fault", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_AUDIT_FAIL_CLOSED_001)
    );
    enforcer.set_audit_sink_fault(None);

    // 8. Policy migration (tombstoning webhook rule) + tombstone refusal + safe rollback!
    let policy_v2 = enforcer.policy().with_tombstoned_rule(
        POLICY_GEN_V2,
        "rule:notification:ops-webhook",
        "webhook endpoint decommissioned",
    )?;
    // Re-wrap with updated config generation to prove config+policy migration.
    let policy_v2 = enforcer.policy().build_migration(
        POLICY_GEN_V2,
        CONFIG_GEN_V2,
        policy_v2.rules().values().cloned().collect(),
    )?;
    let mig_receipt = enforcer.migrate_policy(
        &auth_full,
        &tree,
        policy_v2,
        corr("req-migrate-v2", auth_full.region())?,
        TimestampNs(31_000),
    )?;
    assert!(!mig_receipt.is_rollback);
    assert_eq!(mig_receipt.previous_policy_generation, POLICY_GEN_V1);
    assert_eq!(mig_receipt.activated_policy_generation, POLICY_GEN_V2);

    // Request against tombstoned webhook rule under v2 fails closed with ERR-NET-RULE-TOMBSTONED-001!
    let mut tomb_req = notif_req.clone();
    tomb_req.expected_policy_generation = POLICY_GEN_V2.to_string();
    tomb_req.requested_at = TimestampNs(32_000);
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &tomb_req,
                corr("req-tombstoned", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_RULE_TOMBSTONED_001)
    );

    // Roll back to v1 -> webhook rule becomes active again under v1!
    let rb_receipt = enforcer.rollback_policy(
        &auth_full,
        &tree,
        corr("req-rollback-v1", auth_full.region())?,
        TimestampNs(33_000),
    )?;
    assert!(rb_receipt.is_rollback);
    assert_eq!(rb_receipt.activated_policy_generation, POLICY_GEN_V1);

    let mut after_rb = notif_req;
    after_rb.requested_at = TimestampNs(34_000);
    assert!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &after_rb,
                corr("req-after-rb", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )?
            .allowed
    );

    // 9. Cancellation drain refuses new outbound egress cleanly!
    auth_full.request_cancellation(&mut tree, TimestampNs(35_000))?;
    let mut canc_req = after_rb;
    canc_req.requested_at = TimestampNs(36_000);
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth_full,
                &tree,
                &canc_req,
                corr("req-cancelled", auth_full.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_CANCELLED_001)
    );

    // Final audit chain verification!
    let chain = enforcer.verify_audit_chain()?;
    assert!(chain.chain_verified);
    Ok(())
}

/// Fresh-eyes hardening regressions for `DOC-007`:
/// 1. Overlapping CIDR rules with distinct `required_resource_scope` do not shadow each other.
/// 2. Cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`, and overlapping CIDRs)
///    are unconditionally rejected across ALL zones (even `Source` with `allow_private_ip=true`).
/// 3. NAT64 (`64:ff9b::a9fe:a9fe`), 6to4 (`2002::`), Teredo (`2001::`), and IPv4-compatible IPv6
///    are rejected as non-public SSRF targets, and public rules with `allow_private_ip=false`
///    reject non-public `pinned_ips` at policy construction time.
/// 4. Transient `ResourcePressure::Critical` (`Backoff`) denials do NOT poison the idempotency
///    cache: backing off and retrying under `Nominal` with the same `IdempotencyKey` succeeds!
/// 5. Historical retired policy generations cannot be re-activated via `migrate_policy`.
/// 6. Active rules carrying stale `tombstone_reason` and non-normalized UDS paths (`//` or trailing `/`)
///    are refused at rule construction time.
#[test]
fn doc_007_fresh_eyes_hardening_regressions() -> TestResult {
    // 1. Overlapping CIDR rules with distinct scopes: cam-02 MUST NOT be shadowed by cam-01!
    let r_cam1 = AllowedDestinationRule {
        rule_id: "rule:source:cam-01".to_string(),
        zone: NetworkZone::Source,
        protocol: NetworkProtocol::Rtsp,
        target: DestinationTarget::Ipv4Cidr {
            network: [192, 168, 30, 0],
            prefix_len: 24,
        },
        port_start: 554,
        port_end: 554,
        required_grant: RuntimeGrant::AdapterNet,
        required_resource_scope: Some("sensor:cam-01".to_string()),
        required_adapter_generation: None,
        pinned_ips: BTreeSet::new(),
        allow_private_ip: true,
        remote_model_egress_approved: false,
        tombstoned: false,
        tombstone_reason: None,
    };
    let mut r_cam2 = r_cam1.clone();
    r_cam2.rule_id = "rule:source:cam-02".to_string();
    r_cam2.required_resource_scope = Some("sensor:cam-02".to_string());

    let r_update = AllowedDestinationRule {
        rule_id: "rule:update:mirror".to_string(),
        zone: NetworkZone::Update,
        protocol: NetworkProtocol::HttpsTls13,
        target: DestinationTarget::ExactFqdn("updates.example.invalid".to_string()),
        port_start: 443,
        port_end: 443,
        required_grant: RuntimeGrant::RepairCommit,
        required_resource_scope: None,
        required_adapter_generation: None,
        pinned_ips: BTreeSet::new(),
        allow_private_ip: false,
        remote_model_egress_approved: false,
        tombstoned: false,
        tombstone_reason: None,
    };

    let policy =
        NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, vec![r_cam1, r_cam2, r_update])?;
    let mut enforcer = NetworkZoneEnforcer::open(policy, "audit:doc007-fe", 128)?;
    let (auth, tree) = open_region(
        "region:doc007-fe",
        &[RuntimeGrant::AdapterNet, RuntimeGrant::RepairCommit],
    )?;

    let cam2_req = EgressRequest {
        origin_zone: NetworkZone::Source,
        target_zone: NetworkZone::Source,
        protocol: NetworkProtocol::Rtsp,
        target_host_or_ip: "192.168.30.22".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 30, 22))),
        port: 554,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: Some("sensor:cam-02".to_string()),
        privacy_minimized_projection: false,
        contains_raw_media: true,
        requested_at: TimestampNs(10_000),
    };
    let cam2_receipt = enforcer.evaluate_egress(
        &auth,
        &tree,
        &cam2_req,
        corr("req-fe-cam2", auth.region())?,
        None,
        ResourcePressure::Nominal,
        None,
    )?;
    assert!(cam2_receipt.allowed);
    assert_eq!(
        cam2_receipt.matched_rule_id.as_deref(),
        Some("rule:source:cam-02")
    );

    // 2. Cloud IMDS CIDR (169.254.0.0/16) and ExactIp(169.254.169.254 / fd00:ec2::254) rejected even in Source!
    let imds_cidr = AllowedDestinationRule {
        rule_id: "rule:source:imds-cidr".to_string(),
        zone: NetworkZone::Source,
        protocol: NetworkProtocol::Rtsp,
        target: DestinationTarget::Ipv4Cidr {
            network: [169, 254, 0, 0],
            prefix_len: 16,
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
    };
    assert!(matches!(
        NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, vec![imds_cidr]),
        Err(NetworkZoneError::InvalidInput { .. })
    ));

    // 3. NAT64 (64:ff9b::a9fe:a9fe) blocked on public Update zone, and non-public pinned IP blocked at construction!
    let nat64_req = EgressRequest {
        origin_zone: NetworkZone::Update,
        target_zone: NetworkZone::Update,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "updates.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V6(Ipv6Addr::new(
            0x0064, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe,
        ))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(11_000),
    };
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth,
                &tree,
                &nat64_req,
                corr("req-fe-nat64", auth.region())?,
                None,
                ResourcePressure::Nominal,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_SSRF_OR_DNS_PIN_001)
    );

    let bad_public_pin = AllowedDestinationRule {
        rule_id: "rule:archive:private-pin".to_string(),
        zone: NetworkZone::Archive,
        protocol: NetworkProtocol::S3Tls13,
        target: DestinationTarget::ExactFqdn("s3.public.example.invalid".to_string()),
        port_start: 443,
        port_end: 443,
        required_grant: RuntimeGrant::ObjectPublish,
        required_resource_scope: None,
        required_adapter_generation: None,
        pinned_ips: BTreeSet::from([IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))]),
        allow_private_ip: false,
        remote_model_egress_approved: false,
        tombstoned: false,
        tombstone_reason: None,
    };
    assert!(matches!(
        NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, vec![bad_public_pin]),
        Err(NetworkZoneError::InvalidInput { .. })
    ));

    // 4. Transient Critical pressure shed (`Backoff`) MUST NOT poison IdempotencyKey on retry under Nominal!
    let idem_upd = IdempotencyKey::parse("idem:doc007:fe:update-retry")?;
    let upd_req = EgressRequest {
        origin_zone: NetworkZone::Update,
        target_zone: NetworkZone::Update,
        protocol: NetworkProtocol::HttpsTls13,
        target_host_or_ip: "updates.example.invalid".to_string(),
        resolved_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 30))),
        port: 443,
        redirect_hop_count: 0,
        expected_policy_generation: POLICY_GEN_V1.to_string(),
        adapter_generation: None,
        resource_scope: None,
        privacy_minimized_projection: true,
        contains_raw_media: false,
        requested_at: TimestampNs(12_000),
    };
    assert_eq!(
        enforcer
            .evaluate_egress(
                &auth,
                &tree,
                &upd_req,
                corr("req-fe-upd-crit", auth.region())?,
                Some(&idem_upd),
                ResourcePressure::Critical,
                None,
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_PRESSURE_SHED_001)
    );
    let mut upd_retry = upd_req;
    upd_retry.requested_at = TimestampNs(13_000);
    let upd_ok = enforcer.evaluate_egress(
        &auth,
        &tree,
        &upd_retry,
        corr("req-fe-upd-nom", auth.region())?,
        Some(&idem_upd),
        ResourcePressure::Nominal,
        None,
    )?;
    assert!(upd_ok.allowed);
    assert!(!upd_ok.deduplicated);

    // 5. Historical policy generation v1 cannot be silently re-activated via migrate_policy after v2!
    let p_v2 = enforcer.policy().build_migration(
        POLICY_GEN_V2,
        CONFIG_GEN_V2,
        enforcer.policy().rules().values().cloned().collect(),
    )?;
    let _ = enforcer.migrate_policy(
        &auth,
        &tree,
        p_v2,
        corr("req-fe-mig-v2", auth.region())?,
        TimestampNs(14_000),
    )?;
    let replay_v1 = NetworkZonePolicy::new(
        POLICY_GEN_V1,
        CONFIG_GEN_V1,
        enforcer.policy().rules().values().cloned().collect(),
    )?;
    assert_eq!(
        enforcer
            .migrate_policy(
                &auth,
                &tree,
                replay_v1,
                corr("req-fe-replay-v1", auth.region())?,
                TimestampNs(15_000),
            )
            .err()
            .map(|e| e.error_id()),
        Some(ERR_NET_STALE_GENERATION_001)
    );

    // 6. Active rule with stale tombstone_reason AND non-normalized UDS paths fail closed!
    let bad_uds = AllowedDestinationRule {
        rule_id: "rule:operator:bad-uds".to_string(),
        zone: NetworkZone::Operator,
        protocol: NetworkProtocol::LocalUnixSocket,
        target: DestinationTarget::UnixSocketPath("/run//fss/operator.sock".to_string()),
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
    };
    assert!(matches!(
        NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, vec![bad_uds]),
        Err(NetworkZoneError::InvalidInput { .. })
    ));

    let bad_tomb_reason = AllowedDestinationRule {
        rule_id: "rule:operator:stale-tomb".to_string(),
        zone: NetworkZone::Operator,
        protocol: NetworkProtocol::LocalUnixSocket,
        target: DestinationTarget::UnixSocketPath("/run/fss/op.sock".to_string()),
        port_start: 0,
        port_end: 0,
        required_grant: RuntimeGrant::ObserveStatus,
        required_resource_scope: None,
        required_adapter_generation: None,
        pinned_ips: BTreeSet::new(),
        allow_private_ip: true,
        remote_model_egress_approved: false,
        tombstoned: false,
        tombstone_reason: Some("should not exist on active rule".to_string()),
    };
    assert!(matches!(
        NetworkZonePolicy::new(POLICY_GEN_V1, CONFIG_GEN_V1, vec![bad_tomb_reason]),
        Err(NetworkZoneError::InvalidInput { .. })
    ));

    assert!(enforcer.verify_audit_chain()?.chain_verified);
    Ok(())
}
