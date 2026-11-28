#![forbid(unsafe_code)]
//! DOC-007 (`fss-x4a.5.7`): Seven-zone network segmentation, capability- and generation-bound
//! destination allowlists, anti-DNS-rebinding, unconditional metadata/SSRF blocks,
//! RISK-026 model-zone remote-egress refusal, RISK-030 compromise containment, and fail-closed
//! sanitized audit proof.

use std::collections::BTreeSet;
use std::error::Error;
use std::time::Instant;

use fss_core::config_lifecycle::DeploymentProfile;
use fss_core::effect::EffectAuthority;
use fss_core::network_zones::{
    DestinationAllowRule, Ipv4AddrPure, Ipv4Cidr, NETWORK_ZONE_DECISION_DOMAIN, NetworkZone,
    NetworkZoneError, NetworkZonePolicy, OutboundAccessRequest, TransportProtocol,
};
use fss_core::telemetry::{AppendOnlyAuditLog, AuditOutcome, AuditSinkState, CorrelationContext};
use fss_core::{OperationId, ResourcePressure, TimestampNs};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn corr(tag: &str) -> TestResult<CorrelationContext> {
    let mut ctx = CorrelationContext::new(format!("trace:doc007:{tag}"), format!("span:{tag}"))?;
    ctx.effect_operation_id = Some(OperationId::parse(format!("op:doc007-{tag}"))?);
    Ok(ctx)
}

fn sample_policy(profile: DeploymentProfile, gen_num: u64) -> TestResult<NetworkZonePolicy> {
    let rules = vec![
        DestinationAllowRule {
            rule_id: "rule:source-cam-driveway".to_owned(),
            zone: NetworkZone::Source,
            required_capability: "CAP-NET-SOURCE-RTSP-001".to_owned(),
            allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
            protocol: TransportProtocol::RtspTcp,
            exact_hostname: None,
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(192, 168, 10, 42), 32)?,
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
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 0), 24)?,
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
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(198, 51, 100, 10), 32)?,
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
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(127, 0, 0, 1), 32)?,
            min_port: 9000,
            max_port: 9000,
        },
    ];
    Ok(NetworkZonePolicy::seal(
        gen_num,
        profile,
        rules,
        BTreeSet::new(),
    )?)
}

#[test]
fn doc_007_seven_zones_allowlist_rule_hygiene_and_positive_permits() -> TestResult {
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
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 1), 32)?,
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
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(198, 51, 100, 99), 32)?,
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
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 50), 32)?,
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
        allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 8), 32)?,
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
    let policy = sample_policy(DeploymentProfile::OwnerPrivateSite, 7)?;
    let mut audit = AppendOnlyAuditLog::new(128)?;

    let rtsp_auth = EffectAuthority::new("svc:ingest", "CAP-NET-SOURCE-RTSP-001", Some(1))?;
    let rtsp_rec = policy.evaluate_outbound(
        &OutboundAccessRequest {
            expected_policy_generation: 7,
            caller_zone: NetworkZone::Source,
            target_zone: NetworkZone::Source,
            caller_adapter_id: "adapter:rtsp-driveway".to_owned(),
            protocol: TransportProtocol::RtspTcp,
            destination_hostname: None,
            resolved_ip: Ipv4AddrPure::new(192, 168, 10, 42),
            port: 554,
            correlation: corr("rtsp-ok")?,
            now: TimestampNs(10),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &rtsp_auth,
        &mut audit,
    )?;
    assert_eq!(rtsp_rec.outcome, AuditOutcome::Allowed);
    assert_eq!(
        rtsp_rec.matched_rule_id.as_deref(),
        Some("rule:source-cam-driveway")
    );
    assert!(rtsp_rec.verify().is_ok());

    let mut tampered = rtsp_rec.clone();
    tampered.port = 8080;
    assert_eq!(tampered.verify(), Err(NetworkZoneError::ReceiptTampered));

    let notify_auth = EffectAuthority::new("svc:alert", "CAP-NET-NOTIFY-WEBHOOK-001", Some(1))?;
    let notify_rec = policy.evaluate_outbound(
        &OutboundAccessRequest {
            expected_policy_generation: 7,
            caller_zone: NetworkZone::Notification,
            target_zone: NetworkZone::Notification,
            caller_adapter_id: "service:alert-relay".to_owned(),
            protocol: TransportProtocol::HttpsTls,
            destination_hostname: Some("alerts.owner.example".to_owned()),
            resolved_ip: Ipv4AddrPure::new(203, 0, 113, 19),
            port: 443,
            correlation: corr("notify-ok")?,
            now: TimestampNs(20),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &notify_auth,
        &mut audit,
    )?;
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
    Ok(())
}

#[test]
fn doc_007_compromise_containment_dns_rebinding_ssrf_and_fail_closed_audit() -> TestResult {
    let start = Instant::now();
    let policy = sample_policy(DeploymentProfile::OwnerPrivateSite, 7)?;
    let mut audit = AppendOnlyAuditLog::new(128)?;

    let notify_auth = EffectAuthority::new("svc:alert", "CAP-NET-NOTIFY-WEBHOOK-001", Some(1))?;
    let rtsp_auth = EffectAuthority::new("svc:ingest", "CAP-NET-SOURCE-RTSP-001", Some(1))?;
    let model_auth = EffectAuthority::new("svc:model", "CAP-NET-MODEL-LOCAL-001", Some(1))?;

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
                correlation: corr("dns-rebind")?,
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
                    correlation: corr(&format!("meta-{idx}"))?,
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
                correlation: corr("pivot-lab")?,
                now: TimestampNs(30),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &EffectAuthority::new("lab:vendor", "CAP-NET-ARCHIVE-ATP-001", Some(1))?,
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
                correlation: corr("pivot-src")?,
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
                correlation: corr("model-exfil")?,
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
                correlation: corr("stale-gen")?,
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
    )?;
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
                correlation: corr("quarantined")?,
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
                correlation: corr("cancelled")?,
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
                correlation: corr("audit-down")?,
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
    Ok(())
}

#[test]
fn doc_007_cidr_supernet_struct_literal_airgap_and_hostname_bypasses_fail_closed() -> TestResult {
    // 1. Manually constructed invalid CIDRs (prefix_len 0 or 33, or unmasked host bits) must never
    //    panic in contains() and must fail closed at NetworkZonePolicy::seal().
    let bad_zero = Ipv4Cidr {
        network: Ipv4AddrPure::new(10, 0, 0, 0),
        prefix_len: 0,
    };
    let bad_wide = Ipv4Cidr {
        network: Ipv4AddrPure::new(10, 0, 0, 0),
        prefix_len: 33,
    };
    let unmasked = Ipv4Cidr {
        network: Ipv4AddrPure::new(192, 168, 1, 5),
        prefix_len: 24,
    };
    assert!(!bad_zero.contains(Ipv4AddrPure::new(10, 0, 0, 1)));
    assert!(!bad_wide.contains(Ipv4AddrPure::new(10, 0, 0, 1)));
    assert!(!unmasked.contains(Ipv4AddrPure::new(192, 168, 1, 5)));

    for bad_cidr in [bad_zero, bad_wide, unmasked] {
        let rule = DestinationAllowRule {
            rule_id: "rule:bad-cidr".to_owned(),
            zone: NetworkZone::Source,
            required_capability: "CAP-NET-SOURCE-RTSP-001".to_owned(),
            allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
            protocol: TransportProtocol::RtspTcp,
            exact_hostname: None,
            allowed_cidr: bad_cidr,
            min_port: 554,
            max_port: 554,
        };
        assert!(matches!(
            NetworkZonePolicy::seal(
                1,
                DeploymentProfile::OwnerPrivateSite,
                vec![rule],
                BTreeSet::new(),
            ),
            Err(NetworkZoneError::InvalidRule(_))
        ));
    }

    // 2. Supernets like 192.168.0.0/15 and 192.168.0.0/13 have an RFC1918 network address
    //    (192.168.0.0) yet include public internet space (192.169.0.0/16..=192.175.0.0/16) and
    //    MUST fail closed for plaintext local protocols and air-gapped zones.
    for prefix in [13_u8, 14, 15] {
        let supernet = Ipv4Cidr::new(Ipv4AddrPure::new(192, 168, 0, 0), prefix)?;
        assert!(supernet.network.is_rfc1918_private());
        assert!(!supernet.is_within_rfc1918_private());
        let rtsp_rule = DestinationAllowRule {
            rule_id: format!("rule:supernet-{prefix}"),
            zone: NetworkZone::Source,
            required_capability: "CAP-NET-SOURCE-RTSP-001".to_owned(),
            allowed_adapter_id: "adapter:rtsp-driveway".to_owned(),
            protocol: TransportProtocol::RtspTcp,
            exact_hostname: None,
            allowed_cidr: supernet,
            min_port: 554,
            max_port: 554,
        };
        assert_eq!(
            NetworkZonePolicy::seal(
                1,
                DeploymentProfile::OwnerPrivateSite,
                vec![rtsp_rule],
                BTreeSet::new(),
            ),
            Err(NetworkZoneError::PlaintextPublicEgressForbidden)
        );
    }

    // 3. HardenedAirGapped forbids non-private Notification and Archive rules as well as Update.
    for zone in [NetworkZone::Notification, NetworkZone::Archive] {
        let rule = DestinationAllowRule {
            rule_id: format!("rule:airgap-{}", zone.stable_id()),
            zone,
            required_capability: "CAP-NET-ARCHIVE-ATP-001".to_owned(),
            allowed_adapter_id: "service:atp-replicator".to_owned(),
            protocol: TransportProtocol::HttpsTls,
            exact_hostname: Some("remote.owner.example".to_owned()),
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 10), 32)?,
            min_port: 443,
            max_port: 443,
        };
        assert_eq!(
            NetworkZonePolicy::seal(
                1,
                DeploymentProfile::HardenedAirGapped,
                vec![rule],
                BTreeSet::new(),
            ),
            Err(NetworkZoneError::AirGapEgressForbidden)
        );
    }

    // 4. Malformed DNS labels (empty label, leading/trailing hyphen) fail closed.
    for bad_host in ["a..example", "-bad.example", "bad-.example"] {
        let rule = DestinationAllowRule {
            rule_id: "rule:bad-host".to_owned(),
            zone: NetworkZone::Notification,
            required_capability: "CAP-NET-NOTIFY-WEBHOOK-001".to_owned(),
            allowed_adapter_id: "service:alert-relay".to_owned(),
            protocol: TransportProtocol::HttpsTls,
            exact_hostname: Some(bad_host.to_owned()),
            allowed_cidr: Ipv4Cidr::new(Ipv4AddrPure::new(203, 0, 113, 10), 32)?,
            min_port: 443,
            max_port: 443,
        };
        assert_eq!(
            NetworkZonePolicy::seal(
                1,
                DeploymentProfile::OwnerPrivateSite,
                vec![rule],
                BTreeSet::new(),
            ),
            Err(NetworkZoneError::InvalidLabel("hostname"))
        );
    }
    Ok(())
}

#[test]
fn doc_007_model_caller_exfiltration_caller_quarantine_airgap_and_error_classification()
-> TestResult {
    let policy = sample_policy(DeploymentProfile::OwnerPrivateSite, 7)?;
    let mut audit = AppendOnlyAuditLog::new(128)?;
    let notify_auth = EffectAuthority::new("svc:alert", "CAP-NET-NOTIFY-WEBHOOK-001", Some(1))?;
    let archive_auth = EffectAuthority::new("svc:archive", "CAP-NET-ARCHIVE-ATP-001", Some(1))?;

    // 1. RISK-026: Model caller targeting an otherwise allowlisted Notification remote endpoint
    //    MUST still be blocked with ModelZoneRemoteEgressForbidden (never bypass via target_zone).
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Model,
                target_zone: NetworkZone::Notification,
                caller_adapter_id: "service:alert-relay".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("alerts.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(203, 0, 113, 19),
                port: 443,
                correlation: corr("model-caller-exfil")?,
                now: TimestampNs(10),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::ModelZoneRemoteEgressForbidden)
    );

    // 2. RISK-030: Model caller attempting loopback lateral pivot into Operator MUST be blocked.
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Model,
                target_zone: NetworkZone::Operator,
                caller_adapter_id: "service:model-runner".to_owned(),
                protocol: TransportProtocol::HttpLocalOnly,
                destination_hostname: Some("localhost".to_owned()),
                resolved_ip: Ipv4AddrPure::new(127, 0, 0, 1),
                port: 9000,
                correlation: corr("model-pivot-op")?,
                now: TimestampNs(11),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::CrossZoneCompromiseDenied {
            from: NetworkZone::Model,
            to: NetworkZone::Operator,
        })
    );

    // 3. Quarantined caller_zone MUST be blocked even when targeting an unquarantined zone.
    let quarantined_caller = NetworkZonePolicy::seal(
        8,
        DeploymentProfile::OwnerPrivateSite,
        policy.rules.clone(),
        BTreeSet::from([NetworkZone::Notification]),
    )?;
    assert_eq!(
        quarantined_caller.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 8,
                caller_zone: NetworkZone::Notification,
                target_zone: NetworkZone::Archive,
                caller_adapter_id: "service:atp-replicator".to_owned(),
                protocol: TransportProtocol::AtpQuic,
                destination_hostname: Some("vault-replica.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(198, 51, 100, 10),
                port: 8443,
                correlation: corr("quarantined-caller")?,
                now: TimestampNs(12),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &archive_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::ZoneQuarantined(NetworkZone::Notification))
    );

    // 4. HardenedAirGapped defense-in-depth at evaluation time (even if policy fields are mutated).
    let mut airgap_mutated = policy.clone();
    airgap_mutated.profile = DeploymentProfile::HardenedAirGapped;
    assert_eq!(
        airgap_mutated.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Notification,
                target_zone: NetworkZone::Notification,
                caller_adapter_id: "service:alert-relay".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("alerts.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(203, 0, 113, 19),
                port: 443,
                correlation: corr("airgap-runtime")?,
                now: TimestampNs(13),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::AirGapEgressForbidden)
    );

    // 5. Valid hostname + valid CIDR IP with wrong adapter or wrong port MUST classify as
    //    DestinationNotAllowlisted rather than falsely blaming DNS rebinding (UndeclaredResolvedIp).
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Notification,
                target_zone: NetworkZone::Notification,
                caller_adapter_id: "service:wrong-adapter".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("alerts.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(203, 0, 113, 19),
                port: 443,
                correlation: corr("wrong-adapter-valid-ip")?,
                now: TimestampNs(14),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::DestinationNotAllowlisted)
    );
    assert_eq!(
        policy.evaluate_outbound(
            &OutboundAccessRequest {
                expected_policy_generation: 7,
                caller_zone: NetworkZone::Notification,
                target_zone: NetworkZone::Notification,
                caller_adapter_id: "service:alert-relay".to_owned(),
                protocol: TransportProtocol::HttpsTls,
                destination_hostname: Some("alerts.owner.example".to_owned()),
                resolved_ip: Ipv4AddrPure::new(203, 0, 113, 19),
                port: 8443,
                correlation: corr("wrong-port-valid-ip")?,
                now: TimestampNs(15),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &notify_auth,
            &mut audit,
        ),
        Err(NetworkZoneError::DestinationNotAllowlisted)
    );
    assert!(AppendOnlyAuditLog::verify_chain(audit.records()).is_ok());
    Ok(())
}
