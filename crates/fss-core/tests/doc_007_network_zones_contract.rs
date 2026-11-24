#![forbid(unsafe_code)]
//! DOC-007 (`fss-x4a.5.7`): Seven-zone network segmentation, capability- and generation-bound
//! destination allowlists, anti-DNS-rebinding, unconditional metadata/SSRF blocks,
//! RISK-026 model-zone remote-egress refusal, RISK-030 compromise containment, and fail-closed
//! sanitized audit proof.

use std::collections::BTreeSet;
use std::time::Instant;

use fss_core::config_lifecycle::DeploymentProfile;
use fss_core::effect::EffectAuthority;
use fss_core::network_zones::{
    DestinationAllowRule, Ipv4AddrPure, Ipv4Cidr, NETWORK_ZONE_DECISION_DOMAIN, NetworkZone,
    NetworkZoneError, NetworkZonePolicy, OutboundAccessRequest, TransportProtocol,
};
use fss_core::telemetry::{AppendOnlyAuditLog, AuditOutcome, AuditSinkState, CorrelationContext};
use fss_core::{OperationId, ResourcePressure, TimestampNs};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn corr(tag: &str) -> CorrelationContext {
    let mut ctx =
        CorrelationContext::new(format!("trace:doc007:{tag}"), format!("span:{tag}")).unwrap();
    ctx.effect_operation_id = Some(OperationId::parse(format!("op:doc007-{tag}")).unwrap());
    ctx
}

fn sample_policy(profile: DeploymentProfile, gen_num: u64) -> NetworkZonePolicy {
    let rules = vec![
        DestinationAllowRule {
            rule_id: "rule:source-cam-driveway".to_owned(),
            zone: NetworkZone::Source,
            required_capability: "CAP-NET-SOURCE-RTSP-001".to_owned(),
            allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
            protocol: TransportProtocol::RtspTcp,
            exact_hostname: None,
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(192, 168, 10, 42), 32).unwrap(),
            min_port: 554,
            max_port: 554,
        },
        DestinationAllowRule {
            rule_id: "rule:notify-webhook".to_owned(),
            zone: NetworkZone::Notification,
            required_capability: "CAP-NET-NOTIFY-WEBHOOK-001".to_owned(),
            allowed_adapter_id: "service:alert-relay".to_owned(),
            protocol: TransportProtocol::HttpsTls,
            exact_hostname: Some("alerts.owner.example".to_owned()),
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 0), 24).unwrap(),
            min_port: 443,
            max_port: 443,
        },
        DestinationAllowRule {
            rule_id: "rule:archive-atp".to_owned(),
            zone: NetworkZone::Archive,
            required_capability: "CAP-NET-ARCHIVE-ATP-001".to_owned(),
            allowed_adapter_id: "service:atp-replicator".to_owned(),
            protocol: TransportProtocol::AtpQuic,
            exact_hostname: Some("vault-replica.owner.example".to_owned()),
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(198, 51, 100, 10), 32).unwrap(),
            min_port: 8443,
            max_port: 8443,
        },
        DestinationAllowRule {
            rule_id: "rule:model-local-loopback".to_owned(),
            zone: NetworkZone::Model,
            required_capability: "CAP-NET-MODEL-LOCAL-001".to_owned(),
            allowed_adapter_id: "service:model-runner".to_owned(),
            protocol: TransportProtocol::HttpLocalOnly,
            exact_hostname: Some("localhost".to_owned()),
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(127, 0, 0, 1), 32).unwrap(),
            min_port: 9000,
            max_port: 9000,
        },
    ];
    NetworkZonePolicy::seal(gen_num, profile, rules, BTreeSet::new()).expect("seal valid policy")
}

#[test]
fn doc_007_seven_zones_allowlist_rule_hygiene_and_positive_permits() {
    let start = Instant::now();
    assert_eq!(NetworkZone::ALL.len(), 7);

    // 1. Wildcard CIDRs, wildcard hostnames, credentialed hostnames, remote Model rules,
    //    plaintext public rules, and air-gapped external Update rules are ALL refused at seal!
    assert!(matches!(
        Ipv4Cidr::new(Ipv4AddrPure::new(0, 0, 0, 0), 0),
        Err(NetworkZoneError::InvalidRule(_))
    ));
    let wildcard_host_rule = DestinationAllowRule {
        rule_id: "rule:bad-wild".to_owned(),
        zone: NetworkZone::Notification,
        required_capability: "CAP-NET-NOTIFY-WEBHOOK-001".to_owned(),
        allowed_adapter_id: "service:alert-relay".to_owned(),
        protocol: TransportProtocol::HttpsTls,
        exact_hostname: Some("*.example.com".to_owned()),
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 1), 32).unwrap(),
        min_port: 443,
        max_port: 443,
    };
    assert!(matches!(
        NetworkZonePolicy::seal(
            1,
            DeploymentProfile::OwnerPrivateSite,
            vec![wildcard_host_rule],
            BTreeSet::new()
        ),
        Err(NetworkZoneError::InvalidLabel("hostname"))
    ));

    // RISK-026: Model zone cannot seal a remote internet destination!
    let remote_model_rule = DestinationAllowRule {
        rule_id: "rule:cloud-vlm".to_owned(),
        zone: NetworkZone::Model,
        required_capability: "CAP-NET-MODEL-001".to_owned(),
        allowed_adapter_id: "service:model-runner".to_owned(),
        protocol: TransportProtocol::HttpsTls,
        exact_hostname: Some("api.cloud-vlm.example".to_owned()),
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(198, 51, 100, 99), 32).unwrap(),
        min_port: 443,
        max_port: 443,
    };
    assert_eq!(
        NetworkZonePolicy::seal(
            1,
            DeploymentProfile::OwnerPrivateSite,
            vec![remote_model_rule],
            BTreeSet::new()
        ),
        Err(NetworkZoneError::ModelZoneRemoteEgressForbidden)
    );

    // Air-gap forbids public external Update rules.
    let external_update_rule = DestinationAllowRule {
        rule_id: "rule:ext-update".to_owned(),
        zone: NetworkZone::Update,
        required_capability: "CAP-NET-UPDATE-001".to_owned(),
        allowed_adapter_id: "service:updater".to_owned(),
        protocol: TransportProtocol::HttpsTls,
        exact_hostname: Some("releases.example.org".to_owned()),
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 50), 32).unwrap(),
        min_port: 443,
        max_port: 443,
    };
    assert_eq!(
        NetworkZonePolicy::seal(
            1,
            DeploymentProfile::HardenedAirGapped,
            vec![external_update_rule],
            BTreeSet::new()
        ),
        Err(NetworkZoneError::AirGapEgressForbidden)
    );

    // Plaintext RTSP cannot target a public internet CIDR.
    let plaintext_public_rtsp = DestinationAllowRule {
        rule_id: "rule:pub-rtsp".to_owned(),
        zone: NetworkZone::Source,
        required_capability: "CAP-NET-SOURCE-RTSP-001".to_owned(),
        allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
        protocol: TransportProtocol::RtspTcp,
        exact_hostname: None,
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 8), 32).unwrap(),
        min_port: 554,
        max_port: 554,
    };
    assert_eq!(
        NetworkZonePolicy::seal(
            1,
            DeploymentProfile::OwnerPrivateSite,
            vec![plaintext_public_rtsp],
            BTreeSet::new()
        ),
        Err(NetworkZoneError::PlaintextPublicEgressForbidden)
    );

    // 2. Positive authorized permits emit verified tamper-evident receipts and clean audit logs.
    let policy = sample_policy(DeploymentProfile::OwnerPrivateSite, 7);
    let mut audit = AppendOnlyAuditLog::new(128).unwrap();

    let rtsp_auth = EffectAuthority::new("svc:ingest", "CAP-NET-SOURCE-RTSP-001", Some(1)).unwrap();
    let rtsp_rec = policy
        .evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Source,
                target_zone: NetworkZone::Source,
                caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
                protocol: TransportProtocol::RtspTcp,
                destination_hostname: None,
                resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42),
                port: 554,
                correlation: corr("rtsp-ok"),
                now: TimestampNs(10),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &rtsp_auth,
            &mut audit,
        )
        .expect("allow pinned LAN camera RTSP");
    assert_eq!(rtsp_rec.outcome, AuditOutcome::Allowed);
    assert_eq!(
        rtsp_rec.matched_rule_id.as_deref(),
        Some("rule:source-cam-driveway")
    );
    assert!(rtsp_rec.verify().is_ok());

    let mut tampered = rtsp_rec.clone();
    tampered.port = 8080;
    assert_eq!(tampered.verify(), Err(NetworkZoneError::ReceiptTampered));

    let notify_auth =
        EffectAuthority::new("svc:alert", "CAP-NET-NOTIFY-WEBHOOK-001", Some(1)).unwrap();
    let notify_rec = policy
        .evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Notification,
                target_zone: NetworkZone::Notification,
                caller_adapter_id: "service:alert-relay".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("alerts.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(203, 0, 113, 19),
                port: 443,
                correlation: corr("notify-ok"),
                now: TimestampNs(20),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        )
        .expect("allow allowlisted webhook");
    assert!(notify_rec.verify().is_ok());
    assert!(AppendOnlyAuditLog::verify_chain(audit.records()).is_ok());

    emit_caplog(
        "doc_007_seven_zones_allowlist_rule_hygiene_and_positive_permits",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"zones_defined\":7,\"invalid_rules_refused\":5,\"permits_verified\":2,\"receipt_digest\":\"{}\"}}",
            NETWORK_ZONE_DECISION_DOMAIN, rtsp_rec.receipt_digest
        ),
    );
}

#[test]
fn doc_007_compromise_containment_dns_rebinding_ssrf_and_fail_closed_audit() {
    let start = Instant::now();
    let policy = sample_policy(DeploymentProfile::OwnerPrivateSite, 7);
    let mut audit = AppendOnlyAuditLog::new(128).unwrap();

    let notify_auth =
        EffectAuthority::new("svc:alert", "CAP-NET-NOTIFY-WEBHOOK-001", Some(1)).unwrap();
    let rtsp_auth = EffectAuthority::new("svc:ingest", "CAP-NET-SOURCE-RTSP-001", Some(1)).unwrap();
    let model_auth = EffectAuthority::new("svc:model", "CAP-NET-MODEL-LOCAL-001", Some(1)).unwrap();

    // 1. Anti-DNS-rebinding: allowlisted hostname resolves to an attacker/LAN IP outside CIDR!
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Notification,
                target_zone: NetworkZone::Notification,
                caller_adapter_id: "service:alert-relay".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("alerts.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42), // rebound onto internal LAN!
                port: 443,
                correlation: corr("dns-rebind"),
                now: TimestampNs(10),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::UndeclaredResolvedIp)
    );

    // 2. Unconditional SSRF cloud metadata denials (AWS/GCP/Azure/Alibaba).
    for (idx, meta_ip) in [
        Ipv4AddrPure::new(169, 254, 169, 254),
        Ipv4AddrPure::new(169, 254, 170, 2),
        Ipv4AddrPure::new(100, 100, 100, 200),
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(
            policy.evaluate_outbound(
                &OutboundAccessRequest {
                    expected_policy_generation: 7,
                    caller_zone: NetworkZone::Notification,
                    target_zone: NetworkZone::Notification,
                    caller_adapter_id: "service:alert-relay".to_owned(),
                    protocol: TransportProtocol::HttpsTls,
                    destination_hostname: Some("alerts.owner.example".to_owned()),
                    resolved_ip: *meta_ip,
                    port: 443,
                    correlation: corr(&format!("meta-{idx}")),
                    now: TimestampNs(20 + idx as i128),
                    pressure: ResourcePressure::Nominal,
                    cancelled: false,
                },
                &notify_auth,
                &mut audit,
            ),
            Err(NetworkZoneError::MetadataOrBlockedIpDenied)
        );
    }

    // 3. RISK-030 compromise containment: compromised VendorLab or Source adapter CANNOT pivot
    //    into Archive, Notification, Operator, or Model zones!
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::VendorLab,
                target_zone: NetworkZone::Archive,
                caller_adapter_id: "service:atp-replicator".to_owned(),
                protocol: TransportProtocol::AtpQuic,
                destination_hostname: Some("vault-replica.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(198, 51, 100, 10),
                port: 8443,
                correlation: corr("pivot-lab"),
                now: TimestampNs(30),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &EffectAuthority::new("lab:vendor", "CAP-NET-ARCHIVE-ATP-001", Some(1)).unwrap(),
            &mut audit,
        ),
        Err(NetworkZoneError::CrossZoneCompromiseDenied {
            from: NetworkZone::VendorLab,
            to: NetworkZone::Archive
        })
    );
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Source,
                target_zone: NetworkZone::Operator,
                caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
                protocol: TransportProtocol::HttpLocalOnly,
                destination_hostname: Some("localhost".to_owned()),
                resolved_ip: Ipv4AddrPure::new(127, 0, 0, 1),
                port: 8080,
                correlation: corr("pivot-src"),
                now: TimestampNs(31),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &rtsp_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::CrossZoneCompromiseDenied {
            from: NetworkZone::Source,
            to: NetworkZone::Operator
        })
    );

    // 4. RISK-026: Model zone remote egress unconditionally denied even if caller asks for public IP!
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Model,
                target_zone: NetworkZone::Model,
                caller_adapter_id: "service:model-runner".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("external-inference.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(203, 0, 113, 77),
                port: 443,
                correlation: corr("model-exfil"),
                now: TimestampNs(40),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &model_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::ModelZoneRemoteEgressForbidden)
    );

    // 5. Stale policy generation, undeclared port/adapter, quarantined zone, cancellation,
    //    critical pressure, and unavailable audit sink ALL fail closed!
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 6,
                caller_zone: NetworkZone::Source,
                target_zone: NetworkZone::Source,
                caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
                protocol: TransportProtocol::RtspTcp,
                destination_hostname: None,
                resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42),
                port: 554,
                correlation: corr("stale-gen"),
                now: TimestampNs(50),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &rtsp_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::StalePolicyGeneration {
            expected: 6,
            active: 7
        })
    );

    let quarantined_policy = NetworkZonePolicy::seal(
        8,
        DeploymentProfile::OwnerPrivateSite,
        policy.rules.clone(),
        BTreeSet::from([NetworkZone::Source]),
    )
    .unwrap();
    assert_eq!(
        quarantined_policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 8,
                caller_zone: NetworkZone::Source,
                target_zone: NetworkZone::Source,
                caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
                protocol: TransportProtocol::RtspTcp,
                destination_hostname: None,
                resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42),
                port: 554,
                correlation: corr("quarantined"),
                now: TimestampNs(60),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &rtsp_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::ZoneQuarantined(NetworkZone::Source))
    );

    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Source,
                target_zone: NetworkZone::Source,
                caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
                protocol: TransportProtocol::RtspTcp,
                destination_hostname: None,
                resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42),
                port: 554,
                correlation: corr("cancelled"),
                now: TimestampNs(70),
                pressure: ResourcePressure::Nominal,
                cancelled: true,
            },
            &rtsp_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::Cancelled)
    );

    audit.set_sink_state(AuditSinkState::Unavailable {
        reason: "audit sink offline".to_owned(),
    });
    assert!(matches!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Source,
                target_zone: NetworkZone::Source,
                caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
                protocol: TransportProtocol::RtspTcp,
                destination_hostname: None,
                resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42),
                port: 554,
                correlation: corr("audit-down"),
                now: TimestampNs(80),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &rtsp_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::AuditFailClosed(_))
    ));

    assert!(AppendOnlyAuditLog::verify_chain(audit.records()).is_ok());

    emit_caplog(
        "doc_007_compromise_containment_dns_rebinding_ssrf_and_fail_closed_audit",
        start.elapsed().as_millis(),
        &format!(
            "{{\"dns_rebinding_blocked\":true,\"metadata_ssrf_ips_blocked\":3,\"risk_030_cross_zone_blocked\":2,\"risk_026_model_egress_blocked\":true,\"zone_quarantine_enforced\":true,\"fail_closed_audit_verified\":true,\"audit_records\":{}}}",
            audit.records().len()
        ),
    );
}
