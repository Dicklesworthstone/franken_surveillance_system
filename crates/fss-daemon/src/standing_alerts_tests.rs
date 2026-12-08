#![forbid(unsafe_code)]
//! Unit and live loopback TLS 1.3 tests for standing bounded live alert rules.

use fss_core::{
    CaptureInterval, DecisionPath, EventEvidence, EvidenceClass, EvidenceEdgeRelation,
    ProbabilityInterval,
};

use super::*;

fn sample_rule(basis: AlertPolicyBasis) -> Result<StandingAlertRule, Box<dyn std::error::Error>> {
    let mut rule = StandingAlertRule {
        rule_id: "rule:front:person".to_owned(),
        policy_basis: basis,
        enabled: true,
        revoked: false,
        zones: BTreeSet::from(["zone:front".to_owned()]),
        kinds: BTreeSet::new(),
        target_id: "hook-home".to_owned(),
        webhook_url: "https://hooks.example.test/fss".to_owned(),
        secret_id: SecretId::parse("secret:webhook:home")?,
        pin_spki: None,
        ca_pem_path: None,
        cooldown_ns: 10_000_000_000,
        burst_capacity: 2,
        refill_period_ns: 60_000_000_000,
        max_retries: 3,
        circuit_breaker_threshold: 2,
        circuit_breaker_cooldown_ns: 30_000_000_000,
        timeout_ms: 5_000,
        include_feedback_link: true,
        approval_digest: ContentDigest::sha256(b"placeholder"),
    };
    rule.approval_digest = rule.commitment_digest();
    rule.validate_structure("test")?;
    Ok(rule)
}

fn sample_event(
    id: &str,
    rev: u64,
    kind: EventKind,
    state: EventState,
    zone: &str,
) -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let event_id = EventId::parse(id)?;
    let evidence = vec![EventEvidence {
        digest: ContentDigest::sha256(id.as_bytes()),
        class: EvidenceClass::Derived,
        failure_domain: "sensor:front".to_owned(),
        supports: true,
        relation: EvidenceEdgeRelation::Supports,
        capsule_digest: None,
        identity_digest: None,
    }];
    let decision_path = DecisionPath {
        policy_generation: ContentDigest::sha256(b"standing-test-policy"),
        fingerprint: ContentDigest::sha256(format!("dp:{id}:{rev}").as_bytes()),
        abstained: false,
        abstention_reason: None,
    };
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: rev,
        supersedes: None,
        state,
        kind,
        interval: CaptureInterval::point(TimestampNs(1_000)),
        uncertainty_reason: None,
        zone_ids: vec![zone.to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.2, 0.8)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

#[test]
fn default_two_sensor_refuses_single_cam_while_single_sensor_rule_labels_honestly()
-> Result<(), Box<dyn std::error::Error>> {
    let ev = sample_event(
        "evt:cam1:1",
        1,
        EventKind::PerimeterBreach,
        EventState::Witnessed,
        "zone:front",
    )?;
    let root = ContentDigest::sha256(b"root1");
    let rev_digest = ContentDigest::sha256(b"rev1");

    // Default rule strictly requires Corroborated (>= 2 sensors).
    let mut two_cam = StandingAlertEngine::new(vec![sample_rule(
        AlertPolicyBasis::CorroboratedTwoSensor,
    )?]);
    let d = two_cam.evaluate(&ev, root, rev_digest, 1_000_000_000_000);
    assert_eq!(
        d,
        vec![StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::RequiresCorroboration,
        }]
    );

    // Explicit opt-in single-sensor rule admits with mandatory uncorroborated markers.
    let mut one_cam = StandingAlertEngine::new(vec![sample_rule(
        AlertPolicyBasis::OperatorStandingSingleSensorRule,
    )?]);
    let d2 = one_cam.evaluate(&ev, root, rev_digest, 1_000_000_000_000);
    assert_eq!(d2.len(), 1);
    let StandingAlertDecision::Dispatch(intent) = &d2[0] else {
        return Err("expected Dispatch for approved single-sensor rule".into());
    };
    assert_eq!(intent.corroboration, "none_single_sensor");
    assert_eq!(intent.event_lifecycle, "witnessed");
    assert!(intent.summary.starts_with(SINGLE_SENSOR_ALERT_PREFIX));
    assert!(intent.structured_metadata_json.contains("\"corroboration\":\"none_single_sensor\""));
    assert!(intent.structured_metadata_json.contains("\"op\":\"AOP-014\""));

    // Exact same (rule, event, rev) is deduplicated even after cooldown expires.
    let dup = one_cam.evaluate(&ev, root, rev_digest, 2_000_000_000_000);
    assert_eq!(
        dup,
        vec![StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::AlreadyDispatched,
        }]
    );
    Ok(())
}

#[test]
fn revoked_tampered_and_plaintext_rules_fail_closed() -> Result<(), Box<dyn std::error::Error>> {
    let ev = sample_event(
        "evt:cam1:2",
        1,
        EventKind::PerimeterBreach,
        EventState::Witnessed,
        "zone:front",
    )?;
    let root = ContentDigest::sha256(b"root2");
    let rev = ContentDigest::sha256(b"rev2");

    let mut revoked = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    revoked.revoked = true;
    let mut eng = StandingAlertEngine::new(vec![revoked]);
    assert_eq!(
        eng.evaluate(&ev, root, rev, 1_000),
        vec![StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::Revoked,
        }]
    );

    // Escalating webhook URL without recomputing approval_digest MUST fail closed.
    let mut tampered = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    tampered.webhook_url = "https://attacker.invalid/exfil".to_owned();
    let mut eng2 = StandingAlertEngine::new(vec![tampered]);
    assert_eq!(
        eng2.evaluate(&ev, root, rev, 1_000),
        vec![StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::ApprovalMismatch,
        }]
    );

    // Plaintext HTTP & inline credentials refused at structure validation.
    let mut http_rule = sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?;
    http_rule.webhook_url = "http://192.168.1.10/hook".to_owned();
    assert!(http_rule.validate_structure("http").is_err());

    let mut cred_rule = sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?;
    cred_rule.webhook_url = "https://user:pass@hooks.example.test/hook".to_owned();
    assert!(matches!(
        cred_rule.validate_structure("cred"),
        Err(DaemonError::SecretInManifest { .. })
    ));
    Ok(())
}

#[test]
fn cooldown_rate_limit_circuit_breaker_and_retry_bounds_hold()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.burst_capacity = 2;
    rule.cooldown_ns = 10_000_000_000;
    rule.refill_period_ns = 60_000_000_000;
    rule.approval_digest = rule.commitment_digest();
    let mut eng = StandingAlertEngine::new(vec![rule]);

    let root = ContentDigest::sha256(b"r");
    let rev = ContentDigest::sha256(b"v");
    let e1 = sample_event("evt:s:1", 1, EventKind::UnknownPresence, EventState::Witnessed, "zone:front")?;
    let e2 = sample_event("evt:s:2", 1, EventKind::UnknownPresence, EventState::Witnessed, "zone:front")?;
    let e3 = sample_event("evt:s:3", 1, EventKind::PerimeterBreach, EventState::Witnessed, "zone:front")?;
    let e4 = sample_event("evt:s:4", 1, EventKind::CovertApproach, EventState::Witnessed, "zone:front")?;

    // 1st admitted (tokens: 2 -> 1).
    assert!(matches!(
        eng.evaluate(&e1, root, rev, 100_000_000_000)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    // Same zone+kind 1s later hits cooldown.
    assert_eq!(
        eng.evaluate(&e2, root, rev, 101_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::CooldownActive,
        }
    );
    // Different kind consumes 2nd token (tokens: 1 -> 0).
    assert!(matches!(
        eng.evaluate(&e3, root, rev, 102_000_000_000)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    // 3rd burst event suppressed by token bucket (alert storm protection).
    assert_eq!(
        eng.evaluate(&e4, root, rev, 103_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::RateLimited,
        }
    );

    // Two pre-send failures open circuit breaker for 30s.
    eng.record_outcome("rule:front:person", StandingDeliveryOutcome::FailedBeforeSend, 200_000_000_000);
    assert!(!eng.is_circuit_open("rule:front:person", 200_000_000_000));
    eng.record_outcome("rule:front:person", StandingDeliveryOutcome::FailedBeforeSend, 201_000_000_000);
    assert!(eng.is_circuit_open("rule:front:person", 210_000_000_000));
    assert_eq!(
        eng.evaluate(&e4, root, rev, 210_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::CircuitOpen,
        }
    );
    // After cooldown + refill, half-open probe is admitted and delivery closes the breaker.
    assert!(matches!(
        eng.evaluate(&e4, root, rev, 240_000_000_000)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    eng.record_outcome("rule:front:person", StandingDeliveryOutcome::Delivered, 241_000_000_000);
    assert!(!eng.is_circuit_open("rule:front:person", 241_000_000_000));

    // Retry delay is bounded & stops at max_retries.
    let d0 = compute_retry_delay_ns(0, 3, 1_000, 10_000, 42).ok_or("expected d0")?;
    let d1 = compute_retry_delay_ns(1, 3, 1_000, 10_000, 42).ok_or("expected d1")?;
    assert!(d1 >= d0);
    assert!(d1 <= 10_000);
    assert_eq!(compute_retry_delay_ns(3, 3, 1_000, 10_000, 42), None);
    Ok(())
}

#[test]
fn live_loopback_tls13_standing_single_camera_webhook_dispatch_and_idempotent_dedup()
-> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::mpsc;

    use fss_core::{BudgetVector, ContextAuthority, RootAuthoritySpec};
    use fss_reference::notify::SystemDnsResolver;
    use fss_reference::notify::ed25519::Ed25519SigningKey;
    use fss_reference::notify::tls13::Tls13Stream;
    use fss_reference::notify::x509::{
        CertBuilderParams, build_ed25519_x509_der, parse_x509_der,
    };
    use fss_vault::{
        CAP_SECRET_READ_001, CAP_SECRET_WRITE_001, KdfParams, LabEntropy, LocalEncryptedVault,
        SecretBytes,
    };

    let now_s: i64 = 1_760_000_000;
    let now = TimestampNs(i128::from(now_s) * 1_000_000_000);
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let leaf_sk = Ed25519SigningKey::from_seed([0x63; 32]);
    let cert_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 42,
            issuer_cn: "FSS standing loopback",
            subject_cn: "FSS standing loopback",
            san_dns: &[],
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            not_before_unix_s: now_s - 3600,
            not_after_unix_s: now_s + 3600,
            is_ca: false,
        },
        &leaf_sk.verifying_key(),
        &leaf_sk,
    );
    let pin = parse_x509_der(&cert_der)?.spki_sha256;

    let (tx, rx) = mpsc::channel::<String>();
    let server_cert = cert_der.clone();
    let server = std::thread::spawn(move || -> Result<(), String> {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        tcp.set_read_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        tcp.set_write_timeout(Some(Duration::from_secs(10)))
            .map_err(|e| e.to_string())?;
        let mut entropy = LabEntropy::from_seed([0x64; 32]);
        let mut tls = Tls13Stream::accept_server(tcp, &[server_cert], &leaf_sk, &mut entropy)
            .map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        let mut buf = [0_u8; 2048];
        loop {
            if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr = std::str::from_utf8(&raw[..end + 2]).map_err(|e| e.to_string())?;
                let cl = hdr
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .ok_or_else(|| "missing Content-Length".to_owned())?;
                if raw.len() >= end + 4 + cl {
                    let full = String::from_utf8_lossy(&raw[..end + 4 + cl]).into_owned();
                    let _ = tx.send(full);
                    break;
                }
            }
            let n = tls
                .read_application_data(&mut buf)
                .map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("unexpected EOF".to_owned());
            }
            raw.extend_from_slice(&buf[..n]);
        }
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        tls.write_application_data(reply)
            .map_err(|e| e.to_string())?;
        Ok(())
    });

    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.webhook_url = format!("https://127.0.0.1:{}/hook", addr.port());
    rule.pin_spki = Some(pin);
    rule.timeout_ms = 10_000;
    rule.approval_digest = rule.commitment_digest();
    let mut engine = StandingAlertEngine::new(vec![rule.clone()]);

    let evt = sample_event(
        "evt:standing:tls:1",
        1,
        EventKind::PerimeterBreach,
        EventState::Witnessed,
        "zone:front",
    )?;
    let root = ContentDigest::sha256(b"standing-root");
    let rev = evt.revision_digest();
    let decisions = engine.evaluate_and_enqueue(&evt, root, rev, now.0);
    assert!(matches!(decisions[0], StandingAlertDecision::Dispatch(_)));
    let pending = engine.drain_pending();
    assert_eq!(pending.len(), 1);
    let intent = &pending[0];
    assert!(intent.summary.starts_with("[UNCORROBORATED · 1 camera] "));
    assert_eq!(
        intent.policy_basis,
        AlertPolicyBasis::OperatorStandingSingleSensorRule
    );

    let tmp = std::env::temp_dir().join(format!(
        "fss-standing-tls-e2e-{}-{}",
        std::process::id(),
        addr.port()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let mut journal = DurableEffectJournal::open_exclusive(tmp.join("standing.journal"))?;

    let probe_target = HttpsWebhookTarget::new(
        &intent.target_id,
        &intent.webhook_url,
        intent.secret_id.clone(),
        TlsTrustPolicy::from_pinned_leaf_spki(pin),
        DisclosureProfile::EventMetadataV1,
        Some(intent.rule_approval_digest),
        None,
    )?;
    let mut vault = LocalEncryptedVault::open_with_entropy(
        tmp.join("vault"),
        KdfParams::for_testing(1)?,
        LabEntropy::from_seed([0x65; 32]),
    );
    vault.initialize(&SecretBytes::from_slice(b"standing-test-passphrase")?)?;
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:standing-tls-e2e".to_owned(),
        operation_id: intent.operation_id.clone(),
        principal: "principal:local-operator".to_owned(),
        capabilities: vec![
            CAP_SECRET_READ_001.to_owned(),
            CAP_SECRET_WRITE_001.to_owned(),
        ],
        deadline: None,
        priority: 1,
        budgets: BudgetVector::builder().bytes(1_048_576).build()?,
        privacy_scope: "privacy:site-test".to_owned(),
        retention_scope: "retention:site-test".to_owned(),
        anchor_universe: root,
        generation: 1,
    })?;
    let secret_cx = SecretAccessCx::new(authority, probe_target.secret_scope, now)?;
    vault.store(
        &secret_cx,
        &intent.secret_id,
        SecretBytes::from_slice(b"super-secret-standing-hmac-key-01")?,
    )?;

    let mut client_entropy = LabEntropy::from_seed([0x66; 32]);
    let dispatched = dispatch_standing_alert_webhook(
        &mut journal,
        intent,
        TlsTrustPolicy::from_pinned_leaf_spki(pin),
        None,
        &vault,
        &secret_cx,
        &SystemDnsResolver,
        &mut client_entropy,
        now,
    )?;
    assert_eq!(dispatched.delivery_receipt.observation.protocol_status, 200);
    let received = rx.recv_timeout(Duration::from_secs(5))?;
    assert!(
        received.contains("UNCORROBORATED") && received.contains("1 camera"),
        "webhook body must label single-camera alert uncorroborated: {received}"
    );
    assert!(
        received.to_ascii_lowercase().contains("x-fss-signature-256"),
        "webhook request must carry HMAC signature header: {received}"
    );
    server
        .join()
        .map_err(|_| "loopback TLS server panicked")?
        .map_err(|e| format!("loopback TLS server failed: {e}"))?;

    // Re-evaluating the same (rule, event_id, revision) must permanently suppress (no resend).
    assert_eq!(
        engine.evaluate(&evt, root, rev, now.0 + 120_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule.rule_id.clone(),
            reason: SuppressionReason::AlreadyDispatched,
        }
    );

    // Revoking the rule via hot reload blocks any future event without re-signing commitment.
    let mut revoked_rule = rule.clone();
    revoked_rule.revoked = true;
    assert_eq!(revoked_rule.commitment_digest(), rule.approval_digest);
    engine.reload_rules(vec![revoked_rule]);
    let evt2 = sample_event(
        "evt:standing:tls:2",
        1,
        EventKind::PerimeterBreach,
        EventState::Witnessed,
        "zone:front",
    )?;
    assert_eq!(
        engine.evaluate(&evt2, root, evt2.revision_digest(), now.0 + 180_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule.rule_id,
            reason: SuppressionReason::Revoked,
        }
    );

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}
