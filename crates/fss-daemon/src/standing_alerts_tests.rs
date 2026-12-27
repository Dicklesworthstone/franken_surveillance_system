#![forbid(unsafe_code)]
//! Unit, regression, and full `RC-06` live loopback TLS 1.3 tests for standing bounded live
//! alert rules, automatic daemon dispatch, rate-limit storms, redacted H3 visual attachments,
//! and live manifest reload revocation.

use fss_core::{
    CaptureInterval, DecisionPath, EventEvidence, EvidenceClass, EvidenceEdgeRelation,
    ProbabilityInterval,
};
use fss_fusion::ScoreCalibration;
use fss_reference::ingest::live_corroborate::{
    BoundedCaptureInterval, CameraTopologyEntry, ClockBasis, LiveCorroborationConfig,
    LiveCorroborationDecision, LiveCorroborationEngine, LiveObservation, SharedZoneOverlap,
    SiteTopologyRegistry,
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
        ca_pem_digest: None,
        use_system_roots: false,
        visual_approval: None,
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
    sample_event_with_zones_and_domains(
        id,
        rev,
        kind,
        state,
        vec![zone.to_owned()],
        &["sensor:front"],
    )
}

fn sample_event_with_zones_and_domains(
    id: &str,
    rev: u64,
    kind: EventKind,
    state: EventState,
    zone_ids: Vec<String>,
    domains: &[&str],
) -> Result<EventHypothesis, Box<dyn std::error::Error>> {
    let event_id = EventId::parse(id)?;
    let evidence = domains
        .iter()
        .enumerate()
        .map(|(idx, domain)| EventEvidence {
            digest: ContentDigest::sha256(format!("{id}:{idx}:{domain}").as_bytes()),
            class: EvidenceClass::Derived,
            failure_domain: (*domain).to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: None,
        })
        .collect();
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
        zone_ids,
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.2, 0.8)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path,
    })
}

fn retained_alert_decision(
    domain_sets: &[&[&str]],
    source_tag: &str,
    reuse_source: bool,
) -> Result<LiveCorroborationDecision, Box<dyn std::error::Error>> {
    let mut topology = SiteTopologyRegistry::new("site:standing-proof");
    for (index, domains) in domain_sets.iter().enumerate() {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: format!("sensor:alert-{index}"),
            failure_domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
            homography: None,
            zones: BTreeSet::from(["zone:front".to_owned()]),
        });
    }
    topology.add_shared_zone(SharedZoneOverlap {
        zone_id: "zone:front".to_owned(),
        cameras: BTreeSet::from(["sensor:alert-0".to_owned(), "sensor:alert-1".to_owned()]),
        max_separation_ns: 1_000,
    });
    let mut config = LiveCorroborationConfig::default_config()?;
    config.fusion = config.fusion.with_calibration(
        "person",
        ScoreCalibration::from_counts("cal:standing-proof", &[0, 500_000], &[(1, 999), (999, 1)])?,
    );
    let mut engine = LiveCorroborationEngine::new(topology, config)?;
    let observation = |index| -> Result<LiveObservation, Box<dyn std::error::Error>> {
        let source_index = if reuse_source { 0 } else { index };
        Ok(LiveObservation {
            sensor_id: format!("sensor:alert-{index}"),
            stream_id: "stream:main".to_owned(),
            zone_id: "zone:front".to_owned(),
            track_id: 1,
            foot_px: None,
            class_label: "person".to_owned(),
            score_ppm: 950_000,
            bounded_capture: BoundedCaptureInterval::new(100, 110, ClockBasis::AuthenticatedNtp)?,
            source_capsule_digest: ContentDigest::sha256(
                format!("source:{source_tag}:{source_index}").as_bytes(),
            ),
            model_receipt_digest: ContentDigest::sha256(
                format!("model:{source_tag}:{index}").as_bytes(),
            ),
            cascade_receipt_digest: ContentDigest::sha256(
                format!("cascade:{source_tag}:{index}").as_bytes(),
            ),
        })
    };
    assert!(engine.ingest_observation(observation(0)?)?.is_empty());
    let decisions = engine.ingest_observation(observation(1)?)?;
    let [decision] = decisions.as_slice() else {
        return Err("expected one retained live alert decision".into());
    };
    Ok(decision.clone())
}

fn assert_retained_suppression(decisions: &[StandingAlertDecision], expected: SuppressionReason) {
    assert!(matches!(
        decisions,
        [StandingAlertDecision::Suppressed { reason, .. }] if *reason == expected
    ));
}

#[test]
fn retained_alert_replays_independent_proof_before_enqueuing()
-> Result<(), Box<dyn std::error::Error>> {
    let decision = retained_alert_decision(&[&["power:a"], &["power:b"]], "independent", false)?;
    let event = decision.outcome.event().ok_or("event missing")?;
    let proof = decision.retained_proof().ok_or("proof missing")?;
    let verified = verify_live_explanation(event, proof.explanation_digest(), proof.objects())?;
    assert_eq!(verified.fusion_outcome.supporting_clusters, 2);
    assert_eq!(event.state, EventState::Corroborated);
    let mut engine =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
    let root = ContentDigest::sha256(b"committed-alert-authority");
    let decisions = engine.evaluate_retained_and_enqueue(
        event,
        root,
        event.revision_digest(),
        Some(proof),
        1_000,
    );
    let [StandingAlertDecision::Dispatch(intent)] = decisions.as_slice() else {
        return Err("independent retained proof did not admit an alert".into());
    };
    assert_eq!(intent.corroboration, "multi_sensor");
    assert_eq!(intent.event_revision_digest, event.revision_digest());
    assert_eq!(engine.pending_count(), 1);
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            event,
            root,
            event.revision_digest(),
            Some(proof),
            1_000,
        ),
        SuppressionReason::AlreadyDispatched,
    );
    assert_eq!(engine.pending_count(), 1);
    Ok(())
}

#[test]
fn retained_alert_missing_proof_cannot_fall_back_to_single_sensor_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let decision = retained_alert_decision(&[&["power:a"], &["power:b"]], "missing", false)?;
    let event = decision.outcome.event().ok_or("event missing")?;
    let root = ContentDigest::sha256(b"committed-alert-authority");
    for basis in [
        AlertPolicyBasis::CorroboratedTwoSensor,
        AlertPolicyBasis::OperatorStandingSingleSensorRule,
    ] {
        let mut engine = StandingAlertEngine::new(vec![sample_rule(basis)?]);
        assert_retained_suppression(
            &engine.evaluate_retained_and_enqueue(
                event,
                root,
                event.revision_digest(),
                None,
                1_000,
            ),
            SuppressionReason::InvalidRetainedEvidence,
        );
        assert_eq!(engine.pending_count(), 0);
        assert!(engine.runtime.is_empty());
        assert!(engine.cooldowns.is_empty());
        assert!(engine.dispatched_set.is_empty());
        // The refused attempt did not spend the event identity or any rate/cooldown budget.
        assert!(matches!(
            engine
                .evaluate_retained_and_enqueue(
                    event,
                    root,
                    event.revision_digest(),
                    decision.retained_proof(),
                    1_000,
                )
                .as_slice(),
            [StandingAlertDecision::Dispatch(_)]
        ));
    }
    Ok(())
}

#[test]
fn retained_alert_refuses_substituted_receipts_and_stale_revision_bindings()
-> Result<(), Box<dyn std::error::Error>> {
    let decision = retained_alert_decision(&[&["power:a"], &["power:b"]], "original", false)?;
    let other = retained_alert_decision(&[&["power:a"], &["power:b"]], "substitution", false)?;
    let event = decision.outcome.event().ok_or("event missing")?;
    let root = ContentDigest::sha256(b"committed-alert-authority");
    let mut engine =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            event,
            root,
            event.revision_digest(),
            other.retained_proof(),
            1_000,
        ),
        SuppressionReason::InvalidRetainedEvidence,
    );
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            event,
            root,
            ContentDigest::sha256(b"wrong-revision"),
            decision.retained_proof(),
            1_000,
        ),
        SuppressionReason::InvalidRetainedEvidence,
    );
    let mut later = event.clone();
    later.revision += 1;
    later.supersedes = Some(event.revision_digest());
    later.verify()?;
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            &later,
            root,
            later.revision_digest(),
            decision.retained_proof(),
            1_000,
        ),
        SuppressionReason::InvalidRetainedEvidence,
    );
    let zero = ContentDigest::parse(format!("sha256:{}", "0".repeat(64)))?;
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            event,
            zero,
            event.revision_digest(),
            decision.retained_proof(),
            1_000,
        ),
        SuppressionReason::InvalidRetainedEvidence,
    );
    assert_eq!(engine.total_admitted(), 0);
    assert_eq!(engine.pending_count(), 0);
    assert!(engine.runtime.is_empty());
    assert!(engine.cooldowns.is_empty());
    assert!(engine.dispatched_set.is_empty());
    assert!(matches!(
        engine
            .evaluate_retained_and_enqueue(
                event,
                root,
                event.revision_digest(),
                decision.retained_proof(),
                1_000,
            )
            .as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    Ok(())
}

#[test]
fn retained_alert_holds_shared_model_provider_and_transitive_failure_domains()
-> Result<(), Box<dyn std::error::Error>> {
    let cases: &[&[&[&str]]] = &[
        &[&["power:a", "model:shared"], &["power:b", "model:shared"]],
        &[
            &["power:a", "provider:shared"],
            &["power:b", "provider:shared"],
        ],
        // The observed cameras have disjoint raw domains but an unobserved bridge camera
        // joins their complete common-cause components in the retained topology.
        &[&["power:a"], &["provider:b"], &["power:a", "provider:b"]],
    ];
    for domains in cases {
        let decision = retained_alert_decision(domains, "shared", false)?;
        let event = decision.outcome.event().ok_or("event missing")?;
        let proof = decision.retained_proof().ok_or("proof missing")?;
        let verified = verify_live_explanation(event, proof.explanation_digest(), proof.objects())?;
        assert_eq!(verified.fusion_outcome.supporting_clusters, 1);
        assert_eq!(event.state, EventState::Indeterminate);
        for basis in [
            AlertPolicyBasis::CorroboratedTwoSensor,
            AlertPolicyBasis::OperatorStandingSingleSensorRule,
        ] {
            let mut engine = StandingAlertEngine::new(vec![sample_rule(basis)?]);
            assert_retained_suppression(
                &engine.evaluate_retained_and_enqueue(
                    event,
                    ContentDigest::sha256(b"root"),
                    event.revision_digest(),
                    Some(proof),
                    1_000,
                ),
                SuppressionReason::TerminalOrRejectedState,
            );
            assert_eq!(engine.pending_count(), 0);
        }
    }
    Ok(())
}

#[test]
fn retained_alert_refuses_forged_cluster_labels_and_substituted_support_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let shared = retained_alert_decision(
        &[&["power:a", "model:shared"], &["power:b", "model:shared"]],
        "forged",
        false,
    )?;
    let mut forged = shared.outcome.event().ok_or("event missing")?.clone();
    forged.state = EventState::Corroborated;
    for (index, edge) in forged
        .evidence
        .iter_mut()
        .filter(|edge| edge.counts_as_support())
        .enumerate()
    {
        edge.failure_domain = format!("claimed-independent:{index}");
    }
    // This passes the legacy scalar-domain contract; only the retained proof reveals the lie.
    forged.verify()?;
    assert!(has_two_normalized_supporting_clusters(&forged));
    let root = ContentDigest::sha256(b"committed-alert-authority");
    let mut engine =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            &forged,
            root,
            forged.revision_digest(),
            shared.retained_proof(),
            1_000,
        ),
        SuppressionReason::InvalidRetainedEvidence,
    );
    let independent = retained_alert_decision(&[&["power:a"], &["power:b"]], "sources", false)?;
    for replacement in 0..3 {
        let mut event = independent.outcome.event().ok_or("event missing")?.clone();
        let edge = event
            .evidence
            .iter_mut()
            .find(|edge| edge.counts_as_support())
            .ok_or("support missing")?;
        let substituted = ContentDigest::sha256(b"unrelated-support");
        match replacement {
            0 => edge.digest = substituted,
            1 => edge.capsule_digest = Some(substituted),
            _ => edge.identity_digest = Some(substituted),
        }
        event.verify()?;
        assert_retained_suppression(
            &engine.evaluate_retained_and_enqueue(
                &event,
                root,
                event.revision_digest(),
                independent.retained_proof(),
                1_000,
            ),
            SuppressionReason::InvalidRetainedEvidence,
        );
    }
    assert_eq!(engine.pending_count(), 0);
    assert_eq!(engine.total_admitted(), 0);
    Ok(())
}

#[test]
fn retained_alert_cannot_use_one_source_capsule_as_two_sensors()
-> Result<(), Box<dyn std::error::Error>> {
    let decision = retained_alert_decision(&[&["power:a"], &["power:b"]], "same-source", true)?;
    let event = decision.outcome.event().ok_or("event missing")?;
    let proof = decision.retained_proof().ok_or("proof missing")?;
    let verified = verify_live_explanation(event, proof.explanation_digest(), proof.objects())?;
    assert_eq!(verified.fusion_outcome.supporting_clusters, 1);
    let mut engine =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
    assert_retained_suppression(
        &engine.evaluate_retained_and_enqueue(
            event,
            ContentDigest::sha256(b"root"),
            event.revision_digest(),
            Some(proof),
            1_000,
        ),
        SuppressionReason::TerminalOrRejectedState,
    );
    assert_eq!(engine.pending_count(), 0);
    Ok(())
}

type ReceivedRequest = (String, Vec<(String, String)>, Vec<u8>);

fn read_http_request_over_tls(
    tls: &mut fss_reference::notify::tls13::Tls13Stream<std::net::TcpStream>,
) -> Result<ReceivedRequest, String> {
    let mut raw = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        if let Some(end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr_str = std::str::from_utf8(&raw[..end + 2]).map_err(|e| e.to_string())?;
            let mut lines = hdr_str.lines();
            let req_line = lines.next().unwrap_or("").to_owned();
            let mut headers = Vec::new();
            let mut content_len: Option<usize> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_owned();
                    let val = v.trim().to_owned();
                    if key.eq_ignore_ascii_case("content-length") {
                        content_len = val.parse::<usize>().ok();
                    }
                    headers.push((key, val));
                }
            }
            let cl = content_len.ok_or_else(|| "missing Content-Length".to_owned())?;
            if raw.len() >= end + 4 + cl {
                let body = raw[end + 4..end + 4 + cl].to_vec();
                return Ok((req_line, headers, body));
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
    let mut two_cam =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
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
    assert!(
        intent
            .structured_metadata_json
            .contains("\"corroboration\":\"none_single_sensor\"")
    );
    assert!(
        intent
            .structured_metadata_json
            .contains("\"op\":\"AOP-013\"")
    );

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
    let mut eng = StandingAlertEngine::new(vec![revoked.clone()]);
    assert_eq!(
        eng.evaluate(&ev, root, rev, 1_000),
        vec![StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::Revoked,
        }]
    );

    // Sticky revocation: reloading the exact same rule commitment with `revoked: false` stays blocked.
    let mut unrevoked_attempt = revoked;
    unrevoked_attempt.revoked = false;
    eng.reload_rules(vec![unrevoked_attempt]);
    assert_eq!(
        eng.evaluate(&ev, root, rev, 2_000),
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
fn two_committed_incidents_share_a_cooldown_but_keep_distinct_review_work_over_ipc()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::{
        DaemonRuntimeDescriptor, DaemonStartConfig, DaemonSupervisor, SiteManifest,
        SyntheticCameraControl, SyntheticCameraDriver,
    };
    use fss_core::{CanonicalDecode, DeltaPriority, MeaningfulDeltaClass, PrincipalId};
    use fss_ipc::{
        DeltaEventSummary, DeltaSubscriptionItem, IpcClient, IpcClientConfig, StreamEndReason,
    };
    use fss_reference::ingest::osd_mask::ImageRect;
    use std::sync::Arc;

    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!("fss-standing-cooldown-{}", std::process::id()));
    fs::create_dir(&path)?;
    let root = Root(path);
    let camera = |name: &str| {
        format!(
            r#"{{
        "sensor_id":"sensor:{name}", "adapter":"synthetic", "endpoint":"synthetic://{name}",
        "zone_id":"entry", "dimensions":[32,32], "failure_domains":["power:{name}"],
        "ring_max_frames":64, "ring_max_bytes":32768, "gop_frames":4
    }}"#
        )
    };
    let mut manifest = SiteManifest::parse_json(&format!(
        r#"{{
        "schema":"fss.site_manifest.v1", "site_id":"site-standing-cooldown",
        "deployment_root":"{}", "ring_cap_bytes":67108864, "retain_hot_ns":86400000000000,
        "soft_watermark_pct":75, "hard_watermark_pct":95,
        "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
        "cameras":[{},{}], "topology":{{"shared_zones":[{{
            "zone_id":"entry", "cameras":["sensor:a","sensor:b"], "max_separation_ns":5000000000
        }}]}}
    }}"#,
        escape_json(&root.0.to_string_lossy()),
        camera("a"),
        camera("b")
    ))?;
    let mut rule = sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?;
    rule.zones = BTreeSet::from(["entry".to_owned()]);
    rule.cooldown_ns = 60_000_000_000;
    rule.pin_spki = Some(ContentDigest::sha256(b"local-dns-failure"));
    rule.max_retries = 1;
    rule.approval_digest = rule.commitment_digest();
    let commitment = rule.approval_digest;
    manifest.alert_rules.push(rule);
    let original_manifest = manifest.digest();
    let mut revoked_manifest = manifest.clone();
    revoked_manifest.alert_rules[0].revoked = true;
    assert_ne!(revoked_manifest.digest(), original_manifest);
    let mut config = DaemonStartConfig::new(manifest);
    let mut controls = Vec::new();
    for camera in &config.manifest.cameras {
        let control = SyntheticCameraControl::new(camera.sensor_id.clone());
        config.custom_drivers.insert(
            camera.sensor_id.clone(),
            Box::new(SyntheticCameraDriver::new(camera, Arc::clone(&control))),
        );
        controls.push(control);
    }
    config.perception_config.default_calibration = Some(ScoreCalibration::from_counts(
        "cal:live-person:v1",
        &[0, 500_000, 800_000],
        &[(2, 80), (15, 19), (95, 1)],
    )?);
    let start = 1_700_000_000_000_000_000_i128;
    config.started_at_ns = start;
    config.enable_ipc = true;
    let mut supervisor = DaemonSupervisor::start(config)?;
    let mut incidents = Vec::new();
    let since = supervisor.storage().head_snapshot()?.commit_sequence;
    for (offset, track) in [(0, 100), (12_000_000_000, 200)] {
        let _ = supervisor.step_tick(start + offset + 100_000_000)?;
        let _ = supervisor.step_tick(start + offset + 200_000_000)?;
        controls[0].inject_motion(
            ImageRect::new(10, 10, 12, 12)?,
            "person",
            930_000,
            None,
            track + 1,
        );
        controls[1].inject_motion(
            ImageRect::new(11, 10, 12, 12)?,
            "person",
            940_000,
            None,
            track + 2,
        );
        let tick = supervisor.step_tick(start + offset + 300_000_000)?;
        let event = tick
            .decisions
            .iter()
            .filter_map(|d| d.outcome.event())
            .find(|event| event.state == EventState::Corroborated)
            .ok_or("independent sources must produce a committed incident")?;
        incidents.push(event.event_id.clone());
    }
    assert_ne!(incidents[0], incidents[1]);
    assert_eq!(supervisor.standing_alerts().pending_count(), 1);
    let outbox = supervisor.notification_outbox(8)?;
    // An admitted incident can still fail before sending. Observe both the
    // scheduled retry and its exhaustion at the same canonical event head.
    let rule = &supervisor.standing_alerts().rules()[0];
    let vault = build_pass3_vault(
        &root.0,
        &rule.target_id,
        "https://hooks.example.test:443/fss",
        &rule.secret_id,
        TimestampNs(start),
    )?;
    let mut entropy = fss_vault::LabEntropy::from_seed([0x59; 32]);
    let mut journal = StandingAlertDispatcher::open_journal(&root.0)?;
    let mut dispatcher =
        StandingAlertDispatcher::new("principal:p3").with_retry_delays(1_000, 2_000);
    for (offset, scheduled) in [(0, 1), (2_000, 0)] {
        let report = supervisor.dispatch_standing_alerts_step(
            &mut dispatcher,
            &mut journal,
            Some(&vault),
            &FailingDnsResolver,
            &mut entropy,
            TimestampNs(start + 12_300_000_000 + offset),
            &|| false,
            |_| None,
        );
        assert_eq!(report.failed_before_send, 1, "{report:?}");
        assert_eq!(report.retry_scheduled, scheduled);
        assert_eq!(dispatcher.pending_retry_count(), scheduled);
    }
    drop(journal);
    let descriptor = DaemonRuntimeDescriptor::read_from_root(&root.0)?;
    for status in [true, false] {
        let mut client = IpcClient::connect(IpcClientConfig {
            deployment_root: root.0.clone(),
            deployment_id: descriptor.site_id.clone(),
            contract_basis_digest: descriptor.contract_basis_digest,
            principal: PrincipalId::parse("principal:local-agent")?,
            capabilities: if status {
                vec!["CAP-OBSERVE-STATUS-001".to_owned()]
            } else {
                Vec::new()
            },
            io_timeout: Duration::from_secs(3),
        })?;
        let request_id = client.next_request_id();
        let mut observed = Vec::new();
        let mut dispatches = Vec::new();
        let mut end = None;
        for message in client.subscribe_deltas(request_id, since, 64)? {
            match message? {
                DeltaSubscriptionItem::Event {
                    summary_canonical, ..
                } => {
                    let delta = DeltaEventSummary::from_canonical_bytes(&summary_canonical)?;
                    if delta.summary.starts_with("standing_alerts_step ") {
                        dispatches.push(delta);
                        continue;
                    }
                    if delta.delta_class == MeaningfulDeltaClass::Hypothesis
                        && delta.summary.starts_with("corroborated ")
                    {
                        observed.push(delta);
                    }
                }
                DeltaSubscriptionItem::End { reason, .. } => end = Some(reason),
            }
        }
        assert_eq!(end, Some(StreamEndReason::Completed));
        assert_eq!(dispatches.len(), 2, "{dispatches:?}");
        for (index, delta) in dispatches.iter().enumerate() {
            assert_eq!(delta.delta_class, MeaningfulDeltaClass::Obligation);
            assert!(delta.delta_class.is_non_coalescible());
            assert_eq!(delta.priority, DeltaPriority::High);
            assert!(!delta.summary.contains("hook-home"));
            assert!(!delta.summary.contains("rule:front"));
            assert!(!delta.summary.contains("https://"));
            assert!(!delta.summary.contains("delivered="));
            assert_eq!(delta.summary.contains("failed_pre_send=1"), status);
            assert_eq!(delta.summary.contains("retries=1"), status && index == 0);
            assert_eq!(
                delta.summary.contains("retry_exhausted=1"),
                status && index == 1
            );
        }
        assert_eq!(observed.len(), 2, "{observed:?}");
        for (i, delta) in observed.iter().enumerate() {
            let candidate = outbox
                .entries
                .iter()
                .find(|row| row.latest.event_id == incidents[i] && row.latest.is_review_required())
                .ok_or("each incident requires its own retained candidate")?;
            assert!(delta.summary.contains(incidents[i].as_str()));
            assert_eq!(
                delta.summary.contains(&candidate.candidate_id.to_text()),
                status
            );
            assert_eq!(delta.summary.contains("standing_queued="), status);
            assert_eq!(delta.summary.contains("cooldown=1"), status && i == 1);
            assert!(!delta.summary.contains("hook-home"));
            assert!(!delta.summary.contains("rule:front"));
            assert_eq!(
                delta.priority,
                if status && i == 1 {
                    DeltaPriority::Critical
                } else {
                    DeltaPriority::High
                }
            );
        }
    }
    supervisor.shutdown_graceful()?;
    // A reader arriving after shutdown missed every IPC update. The ordinary
    // cold outbox must still distinguish queue admission from a held incident.
    let cold = crate::notification_outbox::inspect_notification_outbox(
        &root.0,
        "site-standing-cooldown",
        Arc::new(fss_object::HostSpoolIo),
        8,
    )?;
    assert_eq!(cold.head, outbox.head);
    assert_eq!(cold.review_required_entries, 2);
    assert!(cold.entries.iter().all(|entry| entry.recovered));
    let report = cold.to_json();
    assert_eq!(
        cold.head.sequence, 3,
        "bootstrap and one append per incident"
    );
    assert_eq!(report.matches(&commitment.to_text()).count(), 2);
    assert_eq!(report.matches(&original_manifest.to_text()).count(), 2);
    assert_eq!(report.matches("\"outcome\":\"cooldown\"").count(), 1);
    assert_eq!(report.matches("\"outcome\":\"queued\"").count(), 1);
    assert_eq!(report.matches("\"severity\":\"unknown\"").count(), 2);
    assert!(!report.contains("hook-home"));
    assert!(!report.contains("rule:front"));
    for (i, event_id) in incidents.iter().enumerate() {
        let entry = cold
            .entries
            .iter()
            .find(|e| &e.latest.event_id == event_id)
            .ok_or("cold review lost a committed incident")?;
        assert_eq!(entry.standing_status(), ["queued", "attention_required"][i]);
        let original = outbox
            .entries
            .iter()
            .find(|e| e.candidate_id == entry.candidate_id)
            .ok_or("candidate identity changed on restart")?;
        assert_eq!(entry.latest, original.latest);
        assert_eq!(entry.latest_standing, original.latest_standing);
    }
    // A different live rule generation must neither rewrite the reason for
    // the old hold nor turn the historical enqueue into permission to resend.
    let mut restart = DaemonStartConfig::new(revoked_manifest);
    restart.started_at_ns = start + 20_000_000_000;
    for camera in &restart.manifest.cameras {
        let control = SyntheticCameraControl::new(camera.sensor_id.clone());
        restart.custom_drivers.insert(
            camera.sensor_id.clone(),
            Box::new(SyntheticCameraDriver::new(camera, control)),
        );
    }
    let mut restarted = DaemonSupervisor::start(restart)?;
    for _ in 0..3 {
        restarted.catch_up_notification_outbox()?;
    }
    let status = restarted.notification_outbox_status();
    assert_eq!(status.refusal, None);
    assert_eq!(status.review_required_entries, Some(2));
    let counts = status
        .standing_reviews
        .ok_or("missing standing review counts")?;
    assert_eq!((counts.attention_required, counts.unknown), (1, 0));
    assert_eq!(restarted.notification_outbox(8)?.to_json(), report);
    assert_eq!(restarted.standing_alerts().pending_count(), 0);
    assert_eq!(restarted.standing_alerts().total_admitted(), 0);
    assert_eq!(restarted.standing_alerts().total_suppressed(), 0);
    let shutdown = restarted.shutdown_graceful()?;
    assert_eq!(shutdown.leaked_obligations, 0);
    assert_eq!(shutdown.active_tasks, 0);
    Ok(())
}

#[test]
fn live_summary_preserves_distinct_cooldown_and_rate_refusals_without_leaking_rules()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::supervisor_notifications::StandingAdmission;
    use fss_core::DeltaPriority;

    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.burst_capacity = 1;
    rule.approval_digest = rule.commitment_digest();
    let mut engine = StandingAlertEngine::new(vec![rule]);
    let root = ContentDigest::sha256(b"committed");
    let review = ContentDigest::sha256(b"candidate");
    for (id, kind, expected) in [
        ("evt:a", EventKind::UnknownPresence, "standing_queued=1"),
        ("evt:b", EventKind::UnknownPresence, "cooldown=1"),
        ("evt:c", EventKind::SensorTamper, "rate_limited=1"),
        (
            "evt:a",
            EventKind::UnknownPresence,
            "duplicate_or_indeterminate=1",
        ),
    ] {
        let event = sample_event(id, 1, kind, EventState::Witnessed, "zone:front")?;
        let decisions = engine.evaluate_and_enqueue(&event, root, event.revision_digest(), 1_000);
        let mut message = format!("event={id}");
        let mut priority = DeltaPriority::High;
        StandingAdmission::Evaluated(decisions).annotate(
            &mut message,
            &mut priority,
            &event,
            Some(review),
        );
        assert!(message.contains(expected), "{message}");
        assert!(message.contains(&review.to_text()));
        assert!(!message.contains("rule:front"));
        assert!(!message.contains("hook-home"));
        assert!(!message.contains("https://"));
        assert!(!message.contains("secret:"));
        if id == "evt:b" || id == "evt:c" {
            assert_eq!(priority, DeltaPriority::Critical);
            assert!(message.contains("standing_queued=0"));
        }
    }
    assert_eq!(engine.pending_count(), 1);
    assert_eq!(engine.total_admitted(), 1);
    Ok(())
}

#[test]
fn cooldown_rate_limit_circuit_breaker_half_open_probe_and_retry_bounds_hold()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.burst_capacity = 2;
    rule.cooldown_ns = 10_000_000_000;
    rule.refill_period_ns = 60_000_000_000;
    rule.approval_digest = rule.commitment_digest();
    let mut eng = StandingAlertEngine::new(vec![rule]);

    let root = ContentDigest::sha256(b"r");
    let rev = ContentDigest::sha256(b"v");
    let e1 = sample_event(
        "evt:s:1",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let e2 = sample_event(
        "evt:s:2",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let e3 = sample_event(
        "evt:s:3",
        1,
        EventKind::PerimeterBreach,
        EventState::Witnessed,
        "zone:front",
    )?;
    let e4 = sample_event(
        "evt:s:4",
        1,
        EventKind::CovertApproach,
        EventState::Witnessed,
        "zone:front",
    )?;
    let e5 = sample_event(
        "evt:s:5",
        1,
        EventKind::SensorTamper,
        EventState::Witnessed,
        "zone:front",
    )?;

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
    eng.record_outcome(
        "rule:front:person",
        "evt:s:1",
        1,
        StandingDeliveryOutcome::FailedBeforeSend,
        200_000_000_000,
    );
    assert!(!eng.is_circuit_open("rule:front:person", 200_000_000_000));
    eng.record_outcome(
        "rule:front:person",
        "evt:s:3",
        1,
        StandingDeliveryOutcome::FailedBeforeSend,
        201_000_000_000,
    );
    assert!(eng.is_circuit_open("rule:front:person", 210_000_000_000));
    assert_eq!(
        eng.evaluate(&e4, root, rev, 210_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::CircuitOpen,
        }
    );
    // After cooldown + refill, ONLY ONE half-open probe is admitted; concurrent 2nd blocks.
    assert!(matches!(
        eng.evaluate(&e4, root, rev, 240_000_000_000)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    assert_eq!(
        eng.evaluate(&e5, root, rev, 240_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: "rule:front:person".to_owned(),
            reason: SuppressionReason::CircuitOpen,
        }
    );
    eng.record_outcome(
        "rule:front:person",
        "evt:s:4",
        1,
        StandingDeliveryOutcome::Delivered,
        241_000_000_000,
    );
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
fn high_m1_indeterminate_survives_fifo_eviction_and_queue_full_preserves_unsent()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.burst_capacity = MAX_ALERT_BURST_CAPACITY;
    rule.cooldown_ns = MIN_ALERT_COOLDOWN_NS;
    rule.refill_period_ns = MIN_ALERT_COOLDOWN_NS;
    rule.approval_digest = rule.commitment_digest();
    let mut eng = StandingAlertEngine::new(vec![rule.clone()]);

    let root = ContentDigest::sha256(b"r-m1");
    let rev = ContentDigest::sha256(b"v-m1");

    // Admit evt:indet:0 and record Indeterminate outcome.
    let indet = sample_event(
        "evt:indet:0",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    assert!(matches!(
        eng.evaluate(&indet, root, rev, 10_000_000_000)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    eng.record_outcome(
        &rule.rule_id,
        "evt:indet:0",
        1,
        StandingDeliveryOutcome::Indeterminate,
        10_000_000_001,
    );
    assert!(eng.is_indeterminate(&rule.rule_id, "evt:indet:0", 1));

    // Pump MAX_DISPATCHED_KEYS + 32 newer events to force complete FIFO turnover of dispatched_order.
    let mut t = 20_000_000_000_i128;
    for i in 1..=(MAX_DISPATCHED_KEYS + 32) {
        let ev = sample_event(
            &format!("evt:fill:{i}"),
            1,
            EventKind::UnknownPresence,
            EventState::Witnessed,
            "zone:front",
        )?;
        let d = eng.evaluate(&ev, root, rev, t);
        assert!(matches!(d[0], StandingAlertDecision::Dispatch(_)), "i={i}");
        t += 2_000_000_000;
    }
    // `evt:indet:0` MUST STILL be suppressed even though dispatched_order evicted it!
    assert_eq!(
        eng.evaluate(&indet, root, rev, t)[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule.rule_id.clone(),
            reason: SuppressionReason::AlreadyDispatched,
        }
    );

    // QueueFull check: fill pending_intents to MAX_PENDING_STANDING_ALERTS, verify extra item
    // returns QueueFull WITHOUT popping oldest unsent alert or burning tokens/dedup state.
    let mut qeng = StandingAlertEngine::new(vec![rule.clone()]);
    let mut qt = 10_000_000_000_i128;
    for i in 0..MAX_PENDING_STANDING_ALERTS {
        let ev = sample_event(
            &format!("evt:q:{i}"),
            1,
            EventKind::PerimeterBreach,
            EventState::Witnessed,
            "zone:front",
        )?;
        let d = qeng.evaluate_and_enqueue(&ev, root, rev, qt);
        assert!(matches!(d[0], StandingAlertDecision::Dispatch(_)));
        qt += 2_000_000_000;
    }
    assert_eq!(qeng.pending_count(), MAX_PENDING_STANDING_ALERTS);
    let overflow_ev = sample_event(
        "evt:q:overflow",
        1,
        EventKind::PerimeterBreach,
        EventState::Witnessed,
        "zone:front",
    )?;
    let overflow = qeng.evaluate_and_enqueue(&overflow_ev, root, rev, qt);
    assert_eq!(
        overflow[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule.rule_id,
            reason: SuppressionReason::QueueFull,
        }
    );
    let mut summary = String::from("witnessed event=evt:q:overflow rev=1");
    let mut priority = fss_core::DeltaPriority::High;
    crate::supervisor_notifications::StandingAdmission::Evaluated(overflow).annotate(
        &mut summary,
        &mut priority,
        &overflow_ev,
        None,
    );
    assert!(summary.contains("queue_full=1"));
    assert!(summary.contains("retained_review=unconfirmed"));
    assert_eq!(priority, fss_core::DeltaPriority::Critical);
    // Oldest unsent intent (`evt:q:0`) MUST still be at the head of the queue!
    let first = qeng.pop_pending().ok_or("expected head intent")?;
    assert_eq!(first.event_id.as_str(), "evt:q:0");
    // Now that a slot freed, `evt:q:overflow` MUST be admitted (was NOT added to dispatched_set!).
    assert!(matches!(
        qeng.evaluate_and_enqueue(&overflow_ev, root, rev, qt)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    Ok(())
}

#[test]
fn high_m2_tuning_knobs_preserve_standing_ids_and_high_m3_strict_corroboration()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rule_a = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule_a.timeout_ms = 5_000;
    rule_a.cooldown_ns = 10_000_000_000;
    rule_a.approval_digest = rule_a.commitment_digest();

    let mut rule_b = rule_a.clone();
    rule_b.timeout_ms = 15_000;
    rule_b.cooldown_ns = 30_000_000_000;
    rule_b.approval_digest = rule_b.commitment_digest();
    assert_ne!(rule_a.approval_digest, rule_b.approval_digest);

    let ev = sample_event(
        "evt:tune:1",
        2,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let root = ContentDigest::sha256(b"root-tune");
    let rev = ev.revision_digest();

    let mut eng_a = StandingAlertEngine::new(vec![rule_a.clone()]);
    let mut eng_b = StandingAlertEngine::new(vec![rule_b]);
    let StandingAlertDecision::Dispatch(ia) = &eng_a.evaluate(&ev, root, rev, 100_000_000_000)[0]
    else {
        return Err("expected dispatch A".into());
    };
    let StandingAlertDecision::Dispatch(ib) = &eng_b.evaluate(&ev, root, rev, 100_000_000_000)[0]
    else {
        return Err("expected dispatch B".into());
    };
    assert_eq!(ia.operation_id, ib.operation_id);
    assert_eq!(ia.idempotency_key, ib.idempotency_key);

    // [HIGH-M3] EventState::AlertDelivered suppressed as TerminalOrRejectedState.
    let delivered_ev = sample_event(
        "evt:term:1",
        1,
        EventKind::PerimeterBreach,
        EventState::AlertDelivered,
        "zone:front",
    )?;
    assert_eq!(
        eng_a.evaluate(
            &delivered_ev,
            root,
            delivered_ev.revision_digest(),
            200_000_000_000
        )[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule_a.rule_id.clone(),
            reason: SuppressionReason::TerminalOrRejectedState,
        }
    );

    // [HIGH-M3] Adjudicated with 1 domain is NOT multi_sensor; 2 independent domains IS multi_sensor.
    let adj_one = sample_event_with_zones_and_domains(
        "evt:adj:1",
        1,
        EventKind::PerimeterBreach,
        EventState::Adjudicated,
        vec!["zone:front".to_owned()],
        &["poe:switch-1"],
    )?;
    let adj_two = sample_event_with_zones_and_domains(
        "evt:adj:2",
        1,
        EventKind::PerimeterBreach,
        EventState::Adjudicated,
        vec!["zone:front".to_owned()],
        &["poe:switch-1", "wifi:home"],
    )?;
    let mut two_eng =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
    assert_eq!(
        two_eng.evaluate(&adj_one, root, adj_one.revision_digest(), 300_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule_a.rule_id.clone(),
            reason: SuppressionReason::RequiresCorroboration,
        }
    );
    let StandingAlertDecision::Dispatch(multi) =
        &two_eng.evaluate(&adj_two, root, adj_two.revision_digest(), 300_000_000_000)[0]
    else {
        return Err("expected dispatch for 2-domain Adjudicated event".into());
    };
    assert_eq!(multi.corroboration, "multi_sensor");

    let mut single_eng = StandingAlertEngine::new(vec![rule_a]);
    let StandingAlertDecision::Dispatch(single_adj) =
        &single_eng.evaluate(&adj_one, root, adj_one.revision_digest(), 300_000_000_000)[0]
    else {
        return Err("expected dispatch for 1-domain Adjudicated under single-sensor rule".into());
    };
    assert_eq!(single_adj.corroboration, "none_single_sensor");
    Ok(())
}

#[test]
fn validation_multizone_cooldown_reload_clamp_and_crit_m2_m4_m5_high_m4_m7()
-> Result<(), Box<dyn std::error::Error>> {
    // Unknown JSON key in StandingAlertRule::from_json_value rejected.
    let base_rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    let unknown_key_json = format!(
        "{{\"rule_id\":\"r1\",\"target_id\":\"t1\",\"webhook_url\":\"https://hooks.example.test/a\",\"secret_id\":\"secret:a\",\"approval_digest\":\"{}\",\"sneaky\":true}}",
        base_rule.approval_digest.to_text()
    );
    let val = fss_core::json_input::parse(&unknown_key_json)?;
    assert!(StandingAlertRule::from_json_value(&val, 0).is_err());

    // Relative / traversal ca_pem_path & zero pin_spki rejected.
    let mut bad_ca = base_rule.clone();
    bad_ca.ca_pem_path = Some(PathBuf::from("relative/ca.pem"));
    assert!(bad_ca.validate_structure("ca_rel").is_err());
    bad_ca.ca_pem_path = Some(PathBuf::from("/etc/ssl/../ca.pem"));
    assert!(bad_ca.validate_structure("ca_dotdot").is_err());

    let mut bad_pin = base_rule.clone();
    bad_pin.pin_spki = Some(ContentDigest::new(DigestAlgorithm::Sha256, [0_u8; 32]));
    assert!(bad_pin.validate_structure("zero_pin").is_err());

    // Multi-zone cooldown key is canonical (reordering zones cannot bypass cooldown).
    let mut mz_rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    mz_rule.zones.clear();
    mz_rule.burst_capacity = 5;
    mz_rule.approval_digest = mz_rule.commitment_digest();
    let mut eng = StandingAlertEngine::new(vec![mz_rule.clone()]);
    let root = ContentDigest::sha256(b"rmz");
    let e_ab = sample_event_with_zones_and_domains(
        "evt:mz:1",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        vec!["zone:a".to_owned(), "zone:b".to_owned()],
        &["sensor:1"],
    )?;
    let e_ba = sample_event_with_zones_and_domains(
        "evt:mz:2",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        vec!["zone:b".to_owned(), "zone:a".to_owned()],
        &["sensor:1"],
    )?;
    assert!(matches!(
        eng.evaluate(&e_ab, root, e_ab.revision_digest(), 100_000_000_000)[0],
        StandingAlertDecision::Dispatch(_)
    ));
    assert_eq!(
        eng.evaluate(&e_ba, root, e_ba.revision_digest(), 101_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: mz_rule.rule_id.clone(),
            reason: SuppressionReason::CooldownActive,
        }
    );

    // Reload shrinks burst_capacity -> tokens clamped, removed rule cooldowns pruned.
    let mut smaller = mz_rule.clone();
    smaller.burst_capacity = 1;
    smaller.approval_digest = smaller.commitment_digest();
    eng.reload_rules(vec![smaller]);
    assert_eq!(eng.runtime.get(&mz_rule.rule_id).map(|r| r.tokens), Some(1));
    eng.reload_rules(Vec::new());
    assert!(eng.cooldowns.is_empty());

    // [HIGH-M7] Percent-encoded query secret (including multi-encoded & encoded `=`), semicolon
    // delimiter, `#fragment`, and hyphenated JSON secret keys rejected.
    assert!(matches!(
        reject_secret_in_endpoint("https://cam.local/live?%74oken=abc", "ep"),
        Err(DaemonError::SecretInManifest { .. })
    ));
    assert!(matches!(
        reject_secret_in_endpoint("https://cam.local/live?%25252574oken=abc", "ep"),
        Err(DaemonError::SecretInManifest { .. })
    ));
    assert!(matches!(
        reject_secret_in_endpoint("https://cam.local/live?%74oken%3Dabc", "ep"),
        Err(DaemonError::SecretInManifest { .. })
    ));
    assert!(matches!(
        reject_secret_in_endpoint("rtsp://192.168.1.50:554/s?ch=1;hmac_key=xyz", "ep"),
        Err(DaemonError::SecretInManifest { .. })
    ));
    assert!(reject_secret_in_endpoint("https://hooks.example.test/a#frag", "ep").is_err());
    let hyphen_secret = r#"{
        "schema": "fss.site_manifest.v1",
        "site_id": "site:hyphen",
        "access-token": "leaked",
        "cameras": [{
            "sensor_id": "sensor:c1",
            "adapter": "synthetic",
            "endpoint": "synthetic://c1"
        }]
    }"#;
    assert!(matches!(
        crate::SiteManifest::parse_json(hyphen_secret),
        Err(DaemonError::SecretInManifest { .. })
    ));

    // [CRIT-M2] Recursive secret rejection in `fss.site_manifest.v2` onboarding parser.
    let nested_secret = r#"{
        "schema": "fss.site_manifest.v2",
        "site_id": "site:nested",
        "generation": 1,
        "network_route": "lan",
        "topology": { "shared_zones": [{ "zone_id": "z", "hmac_key": "leaked" }] },
        "sources": [{
            "source_id": "source:c1", "generation": 1, "kind": "rtsp",
            "peer": "192.168.1.50:554", "authority": "192.168.1.50:554",
            "presentation": "/live", "control_root": "/live", "stream_role": "main",
            "authentication": null, "retention_class": "ordinary",
            "rights_verdict_ref": "fldt:rights:test", "zones": [], "payment_masks": [],
            "max_connections": 1, "owner_authorized": true, "plaintext": true,
            "retain_originals": true
        }]
    }"#;
    assert!(fss_reference::site::parse_manifest(nested_secret.as_bytes()).is_err());
    assert!(matches!(
        crate::SiteManifest::parse_json(nested_secret),
        Err(DaemonError::SecretInManifest { .. })
    ));

    // [HIGH-M4] Onboarding projection refuses !owner_authorized, !plaintext, payment_masks.
    for (field, replacement) in [
        ("\"owner_authorized\": true", "\"owner_authorized\": false"),
        ("\"plaintext\": true", "\"plaintext\": false"),
        (
            "\"payment_masks\": []",
            "\"payment_masks\": [{\"x\":0,\"y\":0,\"width\":100,\"height\":100}]",
        ),
    ] {
        let base = r#"{
            "schema": "fss.site_manifest.v2",
            "site_id": "site:guard",
            "generation": 1,
            "network_route": "lan",
            "sources": [{
                "source_id": "source:c1", "generation": 1, "kind": "rtsp",
                "peer": "192.168.1.50:554", "authority": "192.168.1.50:554",
                "presentation": "/live", "control_root": "/live", "stream_role": "main",
                "authentication": null, "retention_class": "ordinary",
                "rights_verdict_ref": "fldt:rights:test", "zones": [], "payment_masks": [],
                "max_connections": 1, "owner_authorized": true, "plaintext": true,
                "retain_originals": true
            }]
        }"#
        .replace(field, replacement);
        assert!(crate::SiteManifest::parse_json(&base).is_err(), "{field}");
    }

    // [CRIT-M5] manifest_reload::restart_required_field allows adding/modifying/revoking alert_rules.
    let m_base = crate::SiteManifest::parse_json(
        r#"{
            "schema": "fss.site_manifest.v1",
            "site_id": "site:reload",
            "cameras": [{
                "sensor_id": "sensor:c1",
                "adapter": "synthetic",
                "endpoint": "synthetic://c1"
            }]
        }"#,
    )?;
    let mut m_added = m_base.clone();
    m_added.alert_rules.push(mz_rule);
    assert_eq!(
        crate::manifest_reload::restart_required_field(&m_base, &m_added),
        None
    );
    let mut m_revoked = m_added.clone();
    m_revoked.alert_rules[0].revoked = true;
    assert_eq!(
        crate::manifest_reload::restart_required_field(&m_added, &m_revoked),
        None
    );

    // [CRIT-M4] Standing metadata binds route_digest and is omitted under references-v1.
    let pin = ContentDigest::sha256(b"pin-crit-m4");
    let meta_app = ContentDigest::sha256(b"meta-app-crit-m4");
    let base_target = HttpsWebhookTarget::new(
        "hook-1",
        "https://hooks.example.test/fss",
        SecretId::parse("secret:webhook:h1")?,
        TlsTrustPolicy::from_pinned_leaf_spki(pin),
        DisclosureProfile::EventMetadataV1,
        Some(meta_app),
        None,
    )?;
    let empty_target = base_target
        .clone()
        .with_standing_metadata(WebhookStandingMetadata::default());
    assert_eq!(base_target.route_digest, empty_target.route_digest);
    let tagged_target = base_target
        .clone()
        .with_standing_metadata(WebhookStandingMetadata {
            corroboration: Some("none_single_sensor".to_owned()),
            policy_basis: Some("operator_standing_single_sensor_rule".to_owned()),
            rule_id: Some("rule:1".to_owned()),
            feedback: None,
        });
    assert_ne!(base_target.route_digest, tagged_target.route_digest);
    Ok(())
}

#[test]
fn live_loopback_tls13_standing_single_camera_webhook_dispatch_and_idempotent_dedup()
-> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::mpsc;

    use fss_reference::notify::SystemDnsResolver;
    use fss_reference::notify::ed25519::Ed25519SigningKey;
    use fss_reference::notify::tls13::Tls13Stream;
    use fss_reference::notify::x509::{CertBuilderParams, build_ed25519_x509_der, parse_x509_der};
    use fss_vault::{
        CAP_SECRET_WRITE_001, KdfParams, LabEntropy, LocalEncryptedVault, SecretBytes,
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

    let (tx, rx) = mpsc::channel::<(Vec<(String, String)>, String)>();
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
        let (_, headers, body) = read_http_request_over_tls(&mut tls)?;
        let _ = tx.send((headers, String::from_utf8_lossy(&body).into_owned()));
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

    // Wrong trust policy (missing rule's SPKI pin) MUST be refused pre-send.
    let mut bad_entropy = LabEntropy::from_seed([0x69; 32]);
    let wrong_pin = ContentDigest::sha256(b"wrong-spki-pin");
    assert!(
        dispatch_standing_alert_webhook(
            &mut journal,
            intent,
            TlsTrustPolicy::from_pinned_leaf_spki(wrong_pin),
            None,
            &vault,
            &secret_cx,
            &SystemDnsResolver,
            &mut bad_entropy,
            now,
        )
        .is_err()
    );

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
    let (headers, body) = rx.recv_timeout(Duration::from_secs(5))?;
    assert!(body.contains("[UNCORROBORATED · 1 camera] "), "{body}");
    assert!(
        body.contains("\"corroboration\":\"none_single_sensor\""),
        "{body}"
    );
    assert!(
        body.contains("\"policy_basis\":\"operator_standing_single_sensor_rule\""),
        "{body}"
    );
    assert!(body.contains("\"rule_id\":\"rule:front:person\""), "{body}");
    assert!(body.contains("\"feedback\":{\"op\":\"AOP-013\""), "{body}");
    assert!(
        headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-fss-signature-256")),
        "missing HMAC signature header"
    );
    server
        .join()
        .map_err(|_| "loopback TLS server panicked")?
        .map_err(|e| format!("loopback TLS server failed: {e}"))?;

    // Re-evaluating same (rule, event_id, revision) permanently suppresses.
    assert_eq!(
        engine.evaluate(&evt, root, rev, now.0 + 120_000_000_000)[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule.rule_id.clone(),
            reason: SuppressionReason::AlreadyDispatched,
        }
    );

    // Revoking via hot reload blocks future events without re-signing commitment.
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

/// Full `RC-06` end-to-end test:
/// 1 camera in a running `DaemonSupervisor` -> motion/detection -> privacy-masked redacted JPEG
/// `H3VisualAttachment` -> automatic live loopback RFC 8446 TLS 1.3 dispatch with verified
/// `X-FSS-Signature-256` & `AOP-013` structured wire fields -> rate-limit storm refusal ->
/// live `ManifestReload` revoking the rule (`CRIT-M5`) with zero subsequent wire POSTs.
#[test]
fn rc06_single_camera_supervisor_redacted_jpeg_live_tls13_rate_limit_and_live_reload_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    run_single_camera_receiver(false)
}

#[test]
fn accepted_webhook_without_reply_is_indeterminate_across_journal_reopen_and_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    run_single_camera_receiver(true)
}

fn run_single_camera_receiver(lose_second_reply: bool) -> Result<(), Box<dyn std::error::Error>> {
    use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use fss_codec_jpeg_encode::{
        EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg,
    };
    use fss_core::SensorId;
    use fss_ipc::ControlPostcondition;
    use fss_reference::ingest::osd_mask::ImageRect;
    use fss_reference::notify::SystemDnsResolver;
    use fss_reference::notify::ed25519::Ed25519SigningKey;
    use fss_reference::notify::tls13::Tls13Stream;
    use fss_reference::notify::webhook::verify_webhook_signature;
    use fss_reference::notify::x509::{CertBuilderParams, build_ed25519_x509_der, parse_x509_der};
    use fss_vault::{
        CAP_SECRET_WRITE_001, KdfParams, LabEntropy, LocalEncryptedVault, SecretBytes,
    };

    use crate::{
        DaemonStartConfig, DaemonSupervisor, SensorDriver, SiteManifest, SyntheticCameraControl,
        SyntheticCameraDriver, SyntheticFrameSpec,
    };

    let now_s: i64 = 1_760_000_000;
    let t0_ns: i128 = i128::from(now_s) * 1_000_000_000;
    let hmac_key = b"rc06-e2e-hmac-signing-secret-key-2026".to_vec();

    // 1. Build a real 32x32 RGB image with a sensitive region (0..16, 0..16), redact with
    //    `transform:bounding_box_redact` (zeroing masked pixels), verify masked bytes, and
    //    encode to a real pure-Rust baseline JPEG wrapped in `H3VisualAttachment`.
    let width = 32_u32;
    let height = 32_u32;
    let mut rgb = vec![0_u8; (width * height * 3) as usize];
    for y in 0..height {
        for x in 0..width {
            let idx = ((y * width + x) * 3) as usize;
            if x < 16 && y < 16 {
                // Sensitive region prior to redaction.
                rgb[idx] = 250;
                rgb[idx + 1] = 10;
                rgb[idx + 2] = 200;
            } else {
                // Unmasked scene context.
                rgb[idx] = 40;
                rgb[idx + 1] = 160;
                rgb[idx + 2] = 220;
            }
        }
    }
    for y in 0..16_u32 {
        for x in 0..16_u32 {
            let idx = ((y * width + x) * 3) as usize;
            rgb[idx] = 0;
            rgb[idx + 1] = 0;
            rgb[idx + 2] = 0;
        }
    }
    for y in 0..16_u32 {
        for x in 0..16_u32 {
            let idx = ((y * width + x) * 3) as usize;
            assert_eq!(
                &rgb[idx..idx + 3],
                &[0, 0, 0],
                "masked region must be redacted"
            );
        }
    }
    let jpeg_limits = EncodeLimits {
        maximum_dimension: 64,
        maximum_pixels: 4_096,
        maximum_output_bytes: 65_536,
    };
    let mut jpeg_budget = EncodeBudget::new(jpeg_limits.work_bound(PixelFormat::Rgb));
    let encoded_jpeg = encode_jpeg(
        width,
        height,
        &rgb,
        ContentDigest::sha256(&rgb).bytes(),
        EncodeConfig {
            quality: 85,
            format: PixelFormat::Rgb,
        },
        &jpeg_limits,
        &mut jpeg_budget,
    )?;
    let mask_binding_digest = ContentDigest::sha256(b"rc06-privacy-mask:0,0,16,16");
    let h3 = H3VisualAttachment::build_redacted(
        ContentDigest::sha256(b"rc06-import"),
        ContentDigest::sha256(b"rc06-capsule"),
        "sensor:front-door",
        mask_binding_digest,
        width,
        height,
        encoded_jpeg.into_bytes(),
    )?;

    // 2. Spawn persistent loopback RFC 8446 TLS 1.3 webhook receiver verifying HMAC-SHA256.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let leaf_sk = Ed25519SigningKey::from_seed([0x71; 32]);
    let cert_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: 99,
            issuer_cn: "FSS RC-06 Loopback",
            subject_cn: "FSS RC-06 Loopback",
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

    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let hit_count = Arc::new(AtomicUsize::new(0));
    let hit_bg = Arc::clone(&hit_count);
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_bg = Arc::clone(&attempts);
    let bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_bg = Arc::clone(&bodies);
    let key_bg = hmac_key.clone();
    let srv_cert = cert_der.clone();

    let server = std::thread::spawn(move || -> Result<(), String> {
        let mut conn_idx = 0_u8;
        while !stop_bg.load(Ordering::Acquire) {
            let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
            if stop_bg.load(Ordering::Acquire) {
                break;
            }
            attempts_bg.fetch_add(1, Ordering::SeqCst);
            conn_idx = conn_idx.wrapping_add(1);
            tcp.set_read_timeout(Some(Duration::from_secs(10)))
                .map_err(|e| e.to_string())?;
            tcp.set_write_timeout(Some(Duration::from_secs(10)))
                .map_err(|e| e.to_string())?;
            let mut entropy = LabEntropy::from_seed([0x72_u8.wrapping_add(conn_idx); 32]);
            let mut tls = Tls13Stream::accept_server(
                tcp,
                std::slice::from_ref(&srv_cert),
                &leaf_sk,
                &mut entropy,
            )
            .map_err(|e| e.to_string())?;
            let (req_line, headers, body) = read_http_request_over_tls(&mut tls)?;
            if !req_line.starts_with("POST /hook HTTP/1.1") {
                return Err(format!("unexpected request line: {req_line}"));
            }
            let find = |name: &str| {
                headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
            };
            let ts: i64 = find("x-fss-timestamp")
                .ok_or_else(|| "missing X-FSS-Timestamp".to_owned())?
                .parse()
                .map_err(|_| "invalid X-FSS-Timestamp".to_owned())?;
            let delivery_id =
                find("x-fss-delivery-id").ok_or_else(|| "missing X-FSS-Delivery-Id".to_owned())?;
            let sig = find("x-fss-signature-256")
                .ok_or_else(|| "missing X-FSS-Signature-256".to_owned())?;
            if !verify_webhook_signature(&key_bg, ts, delivery_id, &body, sig) {
                return Err("HMAC-SHA256 verification failed".to_owned());
            }
            hit_bg.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut guard) = bodies_bg.lock() {
                guard.push(String::from_utf8_lossy(&body).into_owned());
            }
            // This receiver has verified and recorded the request. Drop the
            // connection before writing a single response byte.
            if lose_second_reply && conn_idx == 2 {
                continue;
            }
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            tls.write_application_data(reply)
                .map_err(|e| e.to_string())?;
            let _ = tls.close_notify();
        }
        Ok(())
    });

    // Stop and join the listener even when a client assertion unwinds.
    struct Receiver {
        addr: std::net::SocketAddr,
        stop: Arc<AtomicBool>,
        worker: Option<std::thread::JoinHandle<Result<(), String>>>,
    }
    impl Receiver {
        fn finish(&mut self) -> Result<(), String> {
            let Some(worker) = self.worker.take() else {
                return Ok(());
            };
            self.stop.store(true, Ordering::Release);
            let _ = TcpStream::connect(self.addr);
            worker.join().map_err(|_| "RC-06 TLS server panicked")?
        }
    }
    impl Drop for Receiver {
        fn drop(&mut self) {
            let _ = self.finish();
        }
    }
    let mut receiver = Receiver {
        addr,
        stop: stop_flag,
        worker: Some(server),
    };

    // 3. Build 1-camera DaemonSupervisor manifest with approved OperatorStandingSingleSensorRule.
    let tmp = std::env::temp_dir().join(format!(
        "fss-rc06-e2e-{}-{}",
        std::process::id(),
        addr.port()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp)?;
    let webhook_url = format!("https://127.0.0.1:{}/hook", addr.port());
    let visual_approval = ContentDigest::sha256(b"rc06-explicit-visual-disclosure-approval");

    let mut rule = StandingAlertRule {
        rule_id: "rule:front:person".to_owned(),
        policy_basis: AlertPolicyBasis::OperatorStandingSingleSensorRule,
        enabled: true,
        revoked: false,
        zones: BTreeSet::from(["zone:entry".to_owned()]),
        kinds: BTreeSet::new(),
        target_id: "hook-rc06".to_owned(),
        webhook_url: webhook_url.clone(),
        secret_id: SecretId::parse("secret:webhook:rc06")?,
        pin_spki: Some(pin),
        ca_pem_path: None,
        ca_pem_digest: None,
        use_system_roots: false,
        visual_approval: Some(visual_approval),
        cooldown_ns: 1_000_000_000,       // 1s cooldown
        burst_capacity: 2,                // allow 2 alerts, storm-refuse 3rd+
        refill_period_ns: 60_000_000_000, // 60s per token
        max_retries: 2,
        circuit_breaker_threshold: 3,
        circuit_breaker_cooldown_ns: 30_000_000_000,
        timeout_ms: 10_000,
        include_feedback_link: true,
        approval_digest: ContentDigest::sha256(b"pending"),
    };
    rule.approval_digest = rule.commitment_digest();
    let render_manifest = |revoked: bool| {
        format!(
            r#"{{
                "schema": "fss.site_manifest.v1",
                "site_id": "site:rc06-home",
                "deployment_root": "{}",
                "ring_cap_bytes": 67108864,
                "soft_watermark_pct": 75,
                "hard_watermark_pct": 95,
                "pack_target_bytes": 65536,
                "scrub_budget_bytes_per_tick": 1048576,
                "retain_hot_ns": 86400000000000,
                "cameras": [{{
                    "sensor_id": "sensor:front-door",
                    "adapter": "synthetic",
                    "endpoint": "synthetic://front-door",
                    "zone_id": "zone:entry",
                    "zones": ["zone:entry"],
                    "dimensions": [32, 32],
                    "failure_domains": ["power:home"],
                    "reconnect_min_ms": 200,
                    "reconnect_max_ms": 2000,
                    "stall_timeout_ms": 120000,
                    "ring_max_frames": 64,
                    "ring_max_bytes": 65536,
                    "gop_frames": 4
                }}],
                "alert_rules": [{{
                    "rule_id": "rule:front:person",
                    "policy_basis": "operator_standing_single_sensor_rule",
                    "enabled": true,
                    "revoked": {revoked},
                    "zones": ["zone:entry"],
                    "target_id": "hook-rc06",
                    "webhook_url": "{webhook_url}",
                    "secret_id": "secret:webhook:rc06",
                    "pin_spki": "{}",
                    "visual_approval": "{}",
                    "cooldown_ns": 1000000000,
                    "burst_capacity": 2,
                    "refill_period_ns": 60000000000,
                    "max_retries": 2,
                    "circuit_breaker_threshold": 3,
                    "circuit_breaker_cooldown_ns": 30000000000,
                    "timeout_ms": 10000,
                    "include_feedback_link": true,
                    "approval_digest": "{}"
                }}]
            }}"#,
            escape_json(&tmp.to_string_lossy()),
            pin.to_text(),
            visual_approval.to_text(),
            rule.approval_digest.to_text(),
        )
    };

    let manifest_path = tmp.join("site.json");
    let manifest_text = render_manifest(false);
    std::fs::write(&manifest_path, &manifest_text)?;
    let manifest = SiteManifest::parse_json(&manifest_text)?;
    let sid = SensorId::parse("sensor:front-door")?;
    let cam_ctrl = SyntheticCameraControl::new(sid.clone());
    let mut drivers: BTreeMap<SensorId, Box<dyn SensorDriver>> = BTreeMap::new();
    drivers.insert(
        sid,
        Box::new(SyntheticCameraDriver::new(
            &manifest.cameras[0],
            Arc::clone(&cam_ctrl),
        )),
    );
    let mut cfg = DaemonStartConfig::new(manifest);
    cfg.manifest_path = Some(manifest_path.clone());
    cfg.root_override = Some(tmp.clone());
    cfg.custom_drivers = drivers;
    cfg.started_at_ns = t0_ns;
    cfg.enable_ipc = false;
    let mut supervisor = DaemonSupervisor::start(cfg)?;

    // Initialize encrypted vault and store HMAC signing key under exact AlertWebhook scope.
    let mut vault = LocalEncryptedVault::open_with_entropy(
        tmp.join("vault"),
        KdfParams::for_testing(1)?,
        LabEntropy::from_seed([0x73; 32]),
    );
    vault.initialize(&SecretBytes::from_slice(b"rc06-vault-passphrase")?)?;
    let scope = SecretScope::new(AdapterFamily::AlertWebhook, "hook-rc06", &webhook_url)?;
    let write_auth = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:rc06:init".to_owned(),
        operation_id: OperationId::parse("op:rc06:vault:init")?,
        principal: "principal:local-operator".to_owned(),
        capabilities: vec![CAP_SECRET_WRITE_001.to_owned()],
        deadline: None,
        priority: 1,
        budgets: BudgetVector::builder().bytes(65_536).build()?,
        privacy_scope: "privacy:rc06".to_owned(),
        retention_scope: "retention:rc06".to_owned(),
        anchor_universe: scope.scope_digest(),
        generation: 1,
    })?;
    let write_cx = SecretAccessCx::new(write_auth, scope, TimestampNs(t0_ns))?;
    vault.store(
        &write_cx,
        &SecretId::parse("secret:webhook:rc06")?,
        SecretBytes::from_slice(&hmac_key)?,
    )?;

    let mut journal = StandingAlertDispatcher::open_journal(&tmp)?;
    let mut dispatcher = StandingAlertDispatcher::default();
    let mut client_entropy = LabEntropy::from_seed([0x74; 32]);
    let never_cancelled = || false;

    // 4. Warm up 2 quiescent ticks, then inject real motion + detection -> automatic TLS 1.3 send!
    let _ = supervisor.step_tick(t0_ns + 100_000_000)?;
    let _ = supervisor.step_tick(t0_ns + 200_000_000)?;
    cam_ctrl.inject_motion(
        ImageRect::new(10, 10, 12, 12)?,
        "person",
        930_000,
        None,
        101,
    );
    let _ = supervisor.step_tick(t0_ns + 300_000_000)?;
    assert_eq!(supervisor.standing_alerts().pending_count(), 1);

    let rep1 = supervisor.dispatch_standing_alerts_step(
        &mut dispatcher,
        &mut journal,
        Some(&vault),
        &SystemDnsResolver,
        &mut client_entropy,
        TimestampNs(t0_ns + 300_000_000),
        &never_cancelled,
        |_| Some(h3.clone()),
    );
    assert_eq!(rep1.delivered, 1, "{rep1:?}");
    assert_eq!(hit_count.load(Ordering::SeqCst), 1);

    // Inspect wire payload: must prove epistemic honesty, AOP-013 feedback, and H3 redaction!
    let first_body = bodies
        .lock()
        .map_err(|_| "bodies mutex poisoned")?
        .first()
        .cloned()
        .ok_or("missing delivered body")?;
    assert!(
        first_body.contains("\"corroboration\":\"none_single_sensor\""),
        "{first_body}"
    );
    assert!(
        first_body.contains("[UNCORROBORATED · 1 camera] "),
        "{first_body}"
    );
    assert!(
        first_body.contains("\"policy_basis\":\"operator_standing_single_sensor_rule\""),
        "{first_body}"
    );
    assert!(
        first_body.contains("\"rule_id\":\"rule:front:person\""),
        "{first_body}"
    );
    assert!(
        first_body.contains("\"feedback\":{\"op\":\"AOP-013\""),
        "{first_body}"
    );
    assert!(
        first_body.contains("\"applied_redaction_transform\":\"transform:bounding_box_redact\""),
        "{first_body}"
    );
    assert!(
        first_body.contains(&h3.receipt_digest.to_text()),
        "{first_body}"
    );
    assert!(first_body.contains("\"jpeg_base64\":\""), "{first_body}");

    // 5. Second burst past 1s cooldown consumes final token (burst_capacity=2); 3rd & 4th bursts
    //    inside the 60s refill period are storm-refused with ZERO extra wire POSTs!
    cam_ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    let _ = supervisor.step_tick(t0_ns + 1_500_000_000)?;
    cam_ctrl.inject_motion(
        ImageRect::new(10, 10, 12, 12)?,
        "person",
        930_000,
        None,
        102,
    );
    let _ = supervisor.step_tick(t0_ns + 2_000_000_000)?;
    let second = supervisor
        .standing_alerts()
        .pending_intents
        .front()
        .ok_or("second live intent missing")?
        .clone();
    let rep2 = supervisor.dispatch_standing_alerts_step(
        &mut dispatcher,
        &mut journal,
        Some(&vault),
        &SystemDnsResolver,
        &mut client_entropy,
        TimestampNs(t0_ns + 2_000_000_000),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep2.delivered, usize::from(!lose_second_reply), "{rep2:?}");
    assert_eq!(
        rep2.indeterminate,
        usize::from(lose_second_reply),
        "{rep2:?}"
    );
    assert_eq!(rep2.retry_scheduled, 0);
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);
    let state = if lose_second_reply {
        "indeterminate"
    } else {
        "adapter_accepted"
    };
    assert_eq!(
        journal
            .operation(&second.operation_id)
            .ok_or("no receipt")?
            .state
            .as_str(),
        state
    );
    if lose_second_reply {
        // Discard the dispatcher's in-memory certainty. Re-present the identical
        // work to a fresh engine and dispatcher with only the replayed journal.
        let path = tmp.join("effects/standing_alerts.fssj");
        let before = fs::read(&path)?;
        drop(journal);
        journal = StandingAlertDispatcher::open_journal(&tmp)?;
        let mut cold = StandingAlertEngine::new(vec![rule.clone()]);
        assert!(cold.requeue_pending_front(second.clone()));
        let mut replay = StandingAlertDispatcher::default();
        let visual_reads = AtomicUsize::new(0);
        let held = replay.dispatch_batch(
            &mut cold,
            &mut journal,
            Some(&vault),
            &SystemDnsResolver,
            &mut client_entropy,
            TimestampNs(t0_ns + 3_000_000_000),
            &never_cancelled,
            |_| {
                visual_reads.fetch_add(1, Ordering::SeqCst);
                None
            },
        );
        assert_eq!(
            visual_reads.load(Ordering::SeqCst),
            0,
            "replayed uncertainty must precede visual access"
        );
        assert_eq!(held.indeterminate, 1);
        assert_eq!(held.attempted, 0);
        assert_eq!(replay.pending_retry_count(), 0);
        assert_eq!(fs::read(path)?, before);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    // Storm bursts #3 and #4 -> token bucket exhausted -> suppressed, zero wire POSTs.
    let suppressed_before = supervisor.standing_alerts().total_suppressed();
    for step in 0_i128..2 {
        let base = t0_ns + 4_000_000_000 + step * 3_000_000_000;
        cam_ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
        let _ = supervisor.step_tick(base)?;
        cam_ctrl.inject_motion(
            ImageRect::new(10, 10, 12, 12)?,
            "perimeter_breach",
            940_000,
            None,
            103 + step as u64,
        );
        let _ = supervisor.step_tick(base + 500_000_000)?;
    }
    assert_eq!(supervisor.standing_alerts().pending_count(), 0);
    assert!(supervisor.standing_alerts().total_suppressed() > suppressed_before);
    let rep_storm = supervisor.dispatch_standing_alerts_step(
        &mut dispatcher,
        &mut journal,
        Some(&vault),
        &SystemDnsResolver,
        &mut client_entropy,
        TimestampNs(t0_ns + 10_000_000_000),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep_storm.attempted, 0);
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);

    // 6. Live `ManifestReload` revoking the alert rule succeeds (CRIT-M5!) without RestartRequired.
    let revoked_text = render_manifest(true);
    std::fs::write(&manifest_path, &revoked_text)?;
    let revoked_candidate = SiteManifest::from_file(&manifest_path)?;
    let shared = supervisor
        .control_shared
        .as_ref()
        .ok_or("missing control_shared")?;
    let reload_approval = shared.expected_manifest_reload_approval(
        supervisor.manifest.digest(),
        revoked_candidate.digest(),
    );
    let post = supervisor.handle_reload_manifest(
        &OperationId::parse("op:rc06:reload:revoke")?,
        reload_approval,
    )?;
    assert!(
        matches!(post, ControlPostcondition::ManifestApplied { .. }),
        "live reload revoking alert_rules must succeed, got: {post:?}"
    );

    // Even after token bucket refills (+70s), revoked rule fires ZERO alerts & ZERO wire POSTs!
    cam_ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    let _ = supervisor.step_tick(t0_ns + 75_000_000_000)?;
    cam_ctrl.inject_motion(
        ImageRect::new(10, 10, 12, 12)?,
        "person",
        950_000,
        None,
        200,
    );
    let _ = supervisor.step_tick(t0_ns + 76_000_000_000)?;
    assert_eq!(supervisor.standing_alerts().pending_count(), 0);
    let rep_after_revoke = supervisor.dispatch_standing_alerts_step(
        &mut dispatcher,
        &mut journal,
        Some(&vault),
        &SystemDnsResolver,
        &mut client_entropy,
        TimestampNs(t0_ns + 76_000_000_000),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep_after_revoke.attempted, 0);
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);
    assert_eq!(
        journal
            .operation(&second.operation_id)
            .ok_or("lost receipt")?
            .state
            .as_str(),
        state
    );

    // Un-revoking the exact same commitment stays stickily refused!
    std::fs::write(&manifest_path, &manifest_text)?;
    let unrevoke_candidate = SiteManifest::from_file(&manifest_path)?;
    let shared2 = supervisor
        .control_shared
        .as_ref()
        .ok_or("missing control_shared")?;
    let unrevoke_approval = shared2.expected_manifest_reload_approval(
        supervisor.manifest.digest(),
        unrevoke_candidate.digest(),
    );
    let _ = supervisor.handle_reload_manifest(
        &OperationId::parse("op:rc06:reload:unrevoke")?,
        unrevoke_approval,
    )?;
    cam_ctrl.push_spec(SyntheticFrameSpec::Quiescent { is_keyframe: true });
    let _ = supervisor.step_tick(t0_ns + 80_000_000_000)?;
    cam_ctrl.inject_motion(
        ImageRect::new(10, 10, 12, 12)?,
        "person",
        950_000,
        None,
        201,
    );
    let _ = supervisor.step_tick(t0_ns + 81_000_000_000)?;
    assert_eq!(supervisor.standing_alerts().pending_count(), 0);
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);

    // 7. Fail-closed vault=None test: never sends unsigned webhook; counts skipped_no_vault.
    let mut no_vault_rule = rule.clone();
    no_vault_rule.rule_id = "rule:front:novault".to_owned();
    no_vault_rule.approval_digest = no_vault_rule.commitment_digest();
    let mut nv_engine = StandingAlertEngine::new(vec![no_vault_rule]);
    let nv_ev = sample_event(
        "evt:nv:1",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:entry",
    )?;
    let _ = nv_engine.evaluate_and_enqueue(
        &nv_ev,
        ContentDigest::sha256(b"nvr"),
        nv_ev.revision_digest(),
        t0_ns,
    );
    let nv_rep = dispatcher.dispatch_batch(
        &mut nv_engine,
        &mut journal,
        None,
        &SystemDnsResolver,
        &mut client_entropy,
        TimestampNs(t0_ns),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(nv_rep.skipped_no_vault, 1);
    assert_eq!(nv_rep.attempted, 0);
    assert_eq!(hit_count.load(Ordering::SeqCst), 2);

    // Clean shutdown of loopback TLS listener thread and supervisor.
    receiver.finish()?;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    let _ = supervisor.shutdown_graceful()?;
    vault.lock();
    let _ = std::fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn pass2_half_open_probe_release_retry_gating_and_single_sensor_counter()
-> Result<(), Box<dyn std::error::Error>> {
    let mut single = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    single.cooldown_ns = 0;
    single.burst_capacity = 8;
    single.circuit_breaker_threshold = 1;
    single.circuit_breaker_cooldown_ns = 10_000_000_000;
    single.approval_digest = single.commitment_digest();
    let two_sensor = sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?;
    let mut two = two_sensor;
    two.rule_id = "rule:two-sensor".to_owned();
    two.approval_digest = two.commitment_digest();

    let mut engine = StandingAlertEngine::new(vec![single.clone(), two]);
    let t0 = 1_735_689_600_000_000_000_i128;

    // Single-sensor witness skips CorroboratedTwoSensor without inflating total_suppressed.
    let e1 = EventId::parse("evt:p2:1")?;
    let d1 = engine.evaluate_single_sensor_witness_and_enqueue(
        &e1,
        EventKind::UnknownPresence,
        &["zone:front".to_owned()],
        ContentDigest::sha256(b"r1"),
        ContentDigest::sha256(b"w1"),
        t0,
    );
    assert_eq!(d1.len(), 1);
    assert_eq!(engine.total_suppressed(), 0);
    let _ = engine.pop_pending();

    // Trip breaker to Open.
    engine.record_outcome(
        &single.rule_id,
        e1.as_str(),
        1,
        StandingDeliveryOutcome::FailedBeforeSend,
        t0,
    );
    assert!(engine.is_circuit_open(&single.rule_id, t0 + 1));

    // After cooldown expires, try_claim_retry_slot allows strictly ONE probe at a time.
    let t1 = t0 + 10_000_000_000;
    assert!(!engine.is_circuit_open(&single.rule_id, t1));
    assert!(engine.try_claim_retry_slot(&single.rule_id, t1));
    assert!(engine.is_circuit_open(&single.rule_id, t1));
    assert!(!engine.try_claim_retry_slot(&single.rule_id, t1));

    // Releasing an unconsumed probe prevents permanent HalfOpen lockout.
    engine.release_half_open_probe(&single.rule_id);
    assert!(!engine.is_circuit_open(&single.rule_id, t1));

    // Reloading rules when a queued probe intent is dropped also releases HalfOpen probe_in_flight.
    let e2 = EventId::parse("evt:p2:2")?;
    let d2 = engine.evaluate_single_sensor_witness_and_enqueue(
        &e2,
        EventKind::UnknownPresence,
        &["zone:front".to_owned()],
        ContentDigest::sha256(b"r2"),
        ContentDigest::sha256(b"w2"),
        t1,
    );
    assert!(matches!(
        d2.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    assert!(engine.is_circuit_open(&single.rule_id, t1));
    let mut updated = single.clone();
    updated.timeout_ms = single.timeout_ms + 500;
    updated.approval_digest = updated.commitment_digest();
    engine.reload_rules(vec![updated]);
    assert_eq!(engine.pending_count(), 0);
    assert!(!engine.is_circuit_open(&single.rule_id, t1));

    // Dispatcher reports no due work when queue & retries are empty (avoids PBKDF2 unlock storm).
    let mut dispatcher = StandingAlertDispatcher::new("principal:p2");
    assert!(!dispatcher.has_due_work(&engine, t1));
    Ok(())
}

struct FailingDnsResolver;

impl DnsResolver for FailingDnsResolver {
    fn resolve(
        &self,
        _hostname: &str,
        _port: u16,
        _now: TimestampNs,
    ) -> Result<fss_reference::notify::DnsResolutionReceipt, NotifyError> {
        Err(NotifyError::pre_send(
            "ERR-NOTIFY-DNS-001",
            "simulated pre-send DNS failure",
        ))
    }
}

fn build_pass3_vault(
    dir: &Path,
    target_id: &str,
    endpoint_scope: &str,
    secret_id: &SecretId,
    now: TimestampNs,
) -> Result<fss_vault::LocalEncryptedVault<fss_vault::LabEntropy>, Box<dyn std::error::Error>> {
    use fss_vault::{
        CAP_SECRET_WRITE_001, KdfParams, LabEntropy, LocalEncryptedVault, SecretBytes,
    };

    let mut vault = LocalEncryptedVault::open_with_entropy(
        dir.join("vault"),
        KdfParams::for_testing(1)?,
        LabEntropy::from_seed([0x81; 32]),
    );
    vault.initialize(&SecretBytes::from_slice(
        b"pass3-standing-vault-passphrase",
    )?)?;
    let scope = SecretScope::new(AdapterFamily::AlertWebhook, target_id, endpoint_scope)?;
    let auth = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:p3:vault".to_owned(),
        operation_id: OperationId::parse("op:p3:vault:init")?,
        principal: "principal:p3".to_owned(),
        capabilities: vec![CAP_SECRET_WRITE_001.to_owned()],
        deadline: None,
        priority: 1,
        budgets: BudgetVector::builder().bytes(65_536).build()?,
        privacy_scope: "privacy:p3".to_owned(),
        retention_scope: "retention:p3".to_owned(),
        anchor_universe: scope.scope_digest(),
        generation: 1,
    })?;
    let cx = SecretAccessCx::new(auth, scope, now)?;
    vault.store(
        &cx,
        secret_id,
        SecretBytes::from_slice(b"pass3-standing-hmac-key-material-01")?,
    )?;
    Ok(vault)
}

#[test]
fn pass3_high1_same_batch_open_stop_has_due_work_half_open_probe_fifo_and_corroboration()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fss_vault::LabEntropy;

    let pin = ContentDigest::sha256(b"pass3-h1-pin");
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.pin_spki = Some(pin);
    rule.cooldown_ns = MIN_ALERT_COOLDOWN_NS;
    rule.burst_capacity = 8;
    rule.refill_period_ns = 60_000_000_000;
    rule.max_retries = 0;
    rule.circuit_breaker_threshold = 1;
    rule.circuit_breaker_cooldown_ns = 30_000_000_000;
    rule.approval_digest = rule.commitment_digest();

    let t0 = 1_760_100_000_000_000_000_i128;
    let tmp = std::env::temp_dir().join(format!("fss-p3-h1-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let vault = build_pass3_vault(
        &tmp,
        &rule.target_id,
        "https://hooks.example.test:443/fss",
        &rule.secret_id,
        TimestampNs(t0),
    )?;
    let mut journal = StandingAlertDispatcher::open_journal(&tmp)?;
    let mut dispatcher = StandingAlertDispatcher::new("principal:p3");
    let mut entropy = LabEntropy::from_seed([0x82; 32]);
    let never_cancelled = || false;
    let root = ContentDigest::sha256(b"p3-h1-root");

    // Enqueue 3 fresh non-probe intents for the same rule.
    let mut engine = StandingAlertEngine::new(vec![rule.clone()]);
    for (idx, id) in ["evt:p3:1", "evt:p3:2", "evt:p3:3"].iter().enumerate() {
        let ev = sample_event(
            id,
            1,
            EventKind::UnknownPresence,
            EventState::Witnessed,
            "zone:front",
        )?;
        let d = engine.evaluate_and_enqueue(
            &ev,
            root,
            ev.revision_digest(),
            t0 + (idx as i128) * 2_000_000_000,
        );
        assert!(matches!(d.as_slice(), [StandingAlertDecision::Dispatch(_)]));
    }
    assert_eq!(engine.pending_count(), 3);

    // Same-batch Open stop: 1st failure trips Open; 2nd & 3rd are requeued untouched in FIFO order.
    let t_dispatch = t0 + 5_000_000_000;
    let rep1 = dispatcher.dispatch_batch(
        &mut engine,
        &mut journal,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t_dispatch),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep1.attempted, 1, "{rep1:?}");
    assert_eq!(rep1.failed_before_send, 1, "{rep1:?}");
    assert_eq!(engine.pending_count(), 2);
    assert!(engine.is_circuit_open(&rule.rule_id, t_dispatch + 1));

    // Cross-tick has_due_work must be false while Open even with pending intents queued.
    assert!(!dispatcher.has_due_work(&engine, t_dispatch + 1_000_000_000));
    let rep_open = dispatcher.dispatch_batch(
        &mut engine,
        &mut journal,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t_dispatch + 1_000_000_000),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep_open.attempted, 0, "{rep_open:?}");
    assert_eq!(engine.pending_count(), 2);

    // Once cooldown elapses, strictly ONE HalfOpen probe executes (FIFO: evt:p3:2 first, evt:p3:3 kept).
    let t_probe = t_dispatch + 30_000_000_000;
    assert!(dispatcher.has_due_work(&engine, t_probe));
    let rep_probe = dispatcher.dispatch_batch(
        &mut engine,
        &mut journal,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t_probe),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep_probe.attempted, 1, "{rep_probe:?}");
    assert_eq!(rep_probe.failed_before_send, 1, "{rep_probe:?}");
    assert_eq!(engine.pending_count(), 1);
    let remaining = engine
        .pop_pending()
        .ok_or("expected evt:p3:3 still queued")?;
    assert_eq!(remaining.event_id.as_str(), "evt:p3:3");
    assert!(!remaining.is_half_open_probe);

    // Mid-batch cancellation requeues fresh intents in reverse so FIFO [f1, f2] holds.
    let mut fifo_engine = StandingAlertEngine::new(vec![rule.clone()]);
    for (idx, id) in ["evt:p3:f1", "evt:p3:f2"].iter().enumerate() {
        let ev = sample_event(
            id,
            1,
            EventKind::PerimeterBreach,
            EventState::Witnessed,
            "zone:front",
        )?;
        let _ = fifo_engine.evaluate_and_enqueue(
            &ev,
            root,
            ev.revision_digest(),
            t0 + (idx as i128) * 2_000_000_000,
        );
    }
    let checks = AtomicUsize::new(0);
    let cancel_in_step3 = || checks.fetch_add(1, Ordering::SeqCst) >= 2;
    let rep_cancel = dispatcher.dispatch_batch(
        &mut fifo_engine,
        &mut journal,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t0 + 10_000_000_000),
        &cancel_in_step3,
        |_| None,
    );
    assert_eq!(rep_cancel.attempted, 0);
    assert_eq!(
        fifo_engine
            .pop_pending()
            .map(|i| i.event_id.as_str().to_owned())
            .as_deref(),
        Some("evt:p3:f1")
    );
    assert_eq!(
        fifo_engine
            .pop_pending()
            .map(|i| i.event_id.as_str().to_owned())
            .as_deref(),
        Some("evt:p3:f2")
    );

    // EventState::Corroborated must also verify >= 2 independent supporting failure domains.
    let corr_one = sample_event_with_zones_and_domains(
        "evt:p3:c1",
        1,
        EventKind::PerimeterBreach,
        EventState::Corroborated,
        vec!["zone:front".to_owned()],
        &["poe:sw1"],
    )?;
    let corr_two = sample_event_with_zones_and_domains(
        "evt:p3:c2",
        1,
        EventKind::PerimeterBreach,
        EventState::Corroborated,
        vec!["zone:front".to_owned()],
        &["poe:sw1", "wifi:ap1"],
    )?;
    assert_eq!(
        AlertPolicyBasis::CorroboratedTwoSensor.corroboration_label_for_event(&corr_one),
        "insufficient"
    );
    assert_eq!(
        AlertPolicyBasis::CorroboratedTwoSensor.corroboration_label_for_event(&corr_two),
        "multi_sensor"
    );
    let mut two_eng =
        StandingAlertEngine::new(vec![sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?]);
    assert_eq!(
        two_eng.evaluate(&corr_one, root, corr_one.revision_digest(), t0)[0],
        StandingAlertDecision::Suppressed {
            rule_id: rule.rule_id.clone(),
            reason: SuppressionReason::RequiresCorroboration,
        }
    );
    let StandingAlertDecision::Dispatch(c2_intent) =
        &two_eng.evaluate(&corr_two, root, corr_two.revision_digest(), t0)[0]
    else {
        return Err("expected Dispatch for 2-domain Corroborated event".into());
    };
    assert_eq!(c2_intent.corroboration, "multi_sensor");

    // Duplicate rule_ids deduplicate cleanly while preserving sticky revocations.
    let mut revoked_dup = rule.clone();
    revoked_dup.revoked = true;
    let dup_eng = StandingAlertEngine::new(vec![rule.clone(), revoked_dup]);
    assert_eq!(dup_eng.rules().len(), 1);
    assert!(dup_eng.is_commitment_revoked(rule.commitment_digest()));

    // Refill reaching burst resets last_refill_ns = now_ns (no banked remainder).
    let mut rt = RuleRuntimeState::new(2, 0);
    rt.tokens = 1;
    rt.refill(2, 60, 90);
    assert_eq!(rt.tokens, 2);
    assert_eq!(rt.last_refill_ns, 90);
    rt.tokens = 0;
    rt.refill(2, 60, 120);
    assert_eq!(rt.tokens, 0);

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn pass3_high2_rogue_extra_spki_pin_and_unset_trust_anchors_rejected()
-> Result<(), Box<dyn std::error::Error>> {
    let pin = ContentDigest::sha256(b"pass3-h2-good-pin");
    let rogue_pin = ContentDigest::sha256(b"pass3-h2-rogue-pin");
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.pin_spki = Some(pin);
    rule.approval_digest = rule.commitment_digest();
    let mut eng = StandingAlertEngine::new(vec![rule]);
    let ev = sample_event(
        "evt:p3:h2:1",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let StandingAlertDecision::Dispatch(intent) = &eng.evaluate(
        &ev,
        ContentDigest::sha256(b"r"),
        ev.revision_digest(),
        1_000,
    )[0] else {
        return Err("expected Dispatch".into());
    };

    assert!(
        validate_trust_against_intent(intent, &TlsTrustPolicy::from_pinned_leaf_spki(pin)).is_ok()
    );
    let with_rogue = TlsTrustPolicy::from_pinned_leaf_spki(pin).with_pinned_leaf_spki(rogue_pin);
    assert!(
        validate_trust_against_intent(intent, &with_rogue).is_err(),
        "OR-semantics rogue extra SPKI pin must be rejected"
    );

    let mut unset = (**intent).clone();
    unset.pin_spki = None;
    unset.ca_pem_path = None;
    unset.use_system_roots = false;
    assert!(
        validate_trust_against_intent(&unset, &TlsTrustPolicy::from_pinned_leaf_spki(pin)).is_err(),
        "intent with no pin_spki, ca_pem_path, or use_system_roots must fail closed"
    );
    Ok(())
}

#[test]
fn pass3_high3_reopened_terminal_journal_ops_do_not_trip_breaker_or_schedule_retry()
-> Result<(), Box<dyn std::error::Error>> {
    use fss_reference::notify::escalation::NotifyEffectStore;
    use fss_vault::LabEntropy;

    let pin = ContentDigest::sha256(b"pass3-h3-pin");
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.pin_spki = Some(pin);
    rule.cooldown_ns = MIN_ALERT_COOLDOWN_NS;
    rule.burst_capacity = 8;
    rule.max_retries = 3;
    rule.circuit_breaker_threshold = 1;
    rule.circuit_breaker_cooldown_ns = 30_000_000_000;
    rule.approval_digest = rule.commitment_digest();

    let t0 = 1_760_200_000_000_000_000_i128;
    let now = TimestampNs(t0);
    let tmp = std::env::temp_dir().join(format!("fss-p3-h3-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let vault = build_pass3_vault(
        &tmp,
        &rule.target_id,
        "https://hooks.example.test:443/fss",
        &rule.secret_id,
        now,
    )?;
    let root = ContentDigest::sha256(b"p3-h3-root");
    let ev_acc = sample_event(
        "evt:p3:h3:acc",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let ev_fail = sample_event(
        "evt:p3:h3:fail",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let ev_ind = sample_event(
        "evt:p3:h3:ind",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;

    let mut engine = StandingAlertEngine::new(vec![rule.clone()]);
    let StandingAlertDecision::Dispatch(intent_acc) = engine
        .evaluate_and_enqueue(&ev_acc, root, ev_acc.revision_digest(), t0)
        .remove(0)
    else {
        return Err("expected acc dispatch".into());
    };
    let StandingAlertDecision::Dispatch(intent_fail) = engine
        .evaluate_and_enqueue(
            &ev_fail,
            root,
            ev_fail.revision_digest(),
            t0 + 2_000_000_000,
        )
        .remove(0)
    else {
        return Err("expected fail dispatch".into());
    };
    let StandingAlertDecision::Dispatch(intent_ind) = engine
        .evaluate_and_enqueue(&ev_ind, root, ev_ind.revision_digest(), t0 + 4_000_000_000)
        .remove(0)
    else {
        return Err("expected ind dispatch".into());
    };

    // Persist AdapterAccepted, Failed, and Indeterminate states, then drop & reopen journal.
    {
        let mut j = StandingAlertDispatcher::open_journal(&tmp)?;
        let route = ContentDigest::sha256(b"p3-h3-route");
        let pre = ContentDigest::sha256(b"p3-h3-pre");

        prepare_notification_effect(
            &mut j,
            &intent_acc.to_notify_payload("https-webhook", None),
            route,
            pre,
            ObligationId::parse("ob:p3:h3:acc")?,
            TimestampNs(t0),
        )?;
        j.commit_effect(&intent_acc.operation_id, TimestampNs(t0 + 1))?;
        j.accept_effect(
            &intent_acc.operation_id,
            TimestampNs(t0 + 2),
            ContentDigest::sha256(b"obs-acc"),
        )?;

        prepare_notification_effect(
            &mut j,
            &intent_fail.to_notify_payload("https-webhook", None),
            route,
            pre,
            ObligationId::parse("ob:p3:h3:fail")?,
            TimestampNs(t0 + 10),
        )?;
        j.commit_effect(&intent_fail.operation_id, TimestampNs(t0 + 11))?;
        j.fail_effect(
            &intent_fail.operation_id,
            TimestampNs(t0 + 12),
            ContentDigest::sha256(b"proof-fail"),
            "ERR-NOTIFY-DNS-001".to_owned(),
        )?;

        prepare_notification_effect(
            &mut j,
            &intent_ind.to_notify_payload("https-webhook", None),
            route,
            pre,
            ObligationId::parse("ob:p3:h3:ind")?,
            TimestampNs(t0 + 20),
        )?;
        j.commit_effect(&intent_ind.operation_id, TimestampNs(t0 + 21))?;
        j.mark_effect_indeterminate(
            &intent_ind.operation_id,
            TimestampNs(t0 + 22),
            "post-write timeout".to_owned(),
        )?;
    }

    let mut reopened = StandingAlertDispatcher::open_journal(&tmp)?;
    let mut dispatcher = StandingAlertDispatcher::new("principal:p3");
    let mut entropy = LabEntropy::from_seed([0x83; 32]);
    let never_cancelled = || false;
    let rep = dispatcher.dispatch_batch(
        &mut engine,
        &mut reopened,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t0 + 10_000_000_000),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep.attempted, 0, "{rep:?}");
    assert_eq!(rep.failed_before_send, 0, "{rep:?}");
    assert_eq!(rep.retry_scheduled, 0, "{rep:?}");
    assert_eq!(rep.indeterminate, 1, "{rep:?}");
    assert_eq!(dispatcher.pending_retry_count(), 0);
    assert!(!engine.is_circuit_open(&rule.rule_id, t0 + 10_000_000_000));
    assert!(engine.is_indeterminate(&rule.rule_id, "evt:p3:h3:ind", 1));

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

#[test]
fn pass4_stale_half_open_probe_cleared_and_single_probe_enforced_plus_ipv6_scope()
-> Result<(), Box<dyn std::error::Error>> {
    use fss_reference::notify::webhook::ValidatedHttpsUrl;
    use fss_vault::LabEntropy;

    let pin = ContentDigest::sha256(b"pass4-probe-pin");
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.pin_spki = Some(pin);
    rule.cooldown_ns = MIN_ALERT_COOLDOWN_NS;
    rule.burst_capacity = 8;
    rule.refill_period_ns = 60_000_000_000;
    rule.max_retries = 0;
    rule.circuit_breaker_threshold = 1;
    rule.circuit_breaker_cooldown_ns = 30_000_000_000;
    rule.approval_digest = rule.commitment_digest();

    let t0 = 1_760_200_000_000_000_000_i128;
    let tmp = std::env::temp_dir().join(format!("fss-p4-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let vault = build_pass3_vault(
        &tmp,
        &rule.target_id,
        "https://hooks.example.test:443/fss",
        &rule.secret_id,
        TimestampNs(t0),
    )?;
    let mut journal = StandingAlertDispatcher::open_journal(&tmp)?;
    let mut dispatcher = StandingAlertDispatcher::new("principal:p4");
    let mut entropy = LabEntropy::from_seed([0x84; 32]);
    let never_cancelled = || false;
    let root = ContentDigest::sha256(b"p4-probe-root");

    // 1. Transition Closed -> Open -> HalfOpen via probe admission, then transition back to Open
    //    via record_outcome: queued pending intent's `is_half_open_probe` must be cleared and NOT
    //    dispatched while Open.
    let mut engine = StandingAlertEngine::new(vec![rule.clone()]);
    engine.record_outcome(
        &rule.rule_id,
        "evt:p4:trip",
        1,
        StandingDeliveryOutcome::FailedBeforeSend,
        t0,
    );
    let t_half = t0 + 30_000_000_000;
    let ev_probe = sample_event(
        "evt:p4:probe1",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let d1 = engine.evaluate_and_enqueue(&ev_probe, root, ev_probe.revision_digest(), t_half);
    assert!(matches!(
        d1.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    assert!(engine.has_active_half_open_probe(&rule.rule_id));

    // Another outcome re-opens the breaker while `evt:p4:probe1` is still queued.
    engine.record_outcome(
        &rule.rule_id,
        "evt:p4:external",
        1,
        StandingDeliveryOutcome::FailedBeforeSend,
        t_half + 1_000_000_000,
    );
    assert!(engine.is_circuit_open(&rule.rule_id, t_half + 2_000_000_000));
    assert!(!dispatcher.has_due_work(&engine, t_half + 2_000_000_000));
    let mut stale = engine.pop_pending().ok_or("expected queued probe1")?;
    assert!(
        !stale.is_half_open_probe,
        "record_outcome transitioning out of HalfOpen must clear pending is_half_open_probe"
    );

    // 2. Even if an intent still carries a stale `is_half_open_probe = true` while Open,
    //    `has_due_work` and `dispatch_batch` must refuse to bypass the Open breaker.
    stale.is_half_open_probe = true;
    assert!(engine.requeue_pending_front(stale));
    assert!(!dispatcher.has_due_work(&engine, t_half + 2_000_000_000));
    let rep_open = dispatcher.dispatch_batch(
        &mut engine,
        &mut journal,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t_half + 2_000_000_000),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep_open.attempted, 0, "{rep_open:?}");
    let after_open = engine.pop_pending().ok_or("expected deferred probe1")?;
    assert!(!after_open.is_half_open_probe);

    // 3. Even if two pending intents both carry `is_half_open_probe = true` while the breaker is
    //    `HalfOpen { probe_in_flight: true }`, at most ONE probe executes in the batch.
    let t_half2 = t_half + 32_000_000_000;
    let ev_a = sample_event(
        "evt:p4:dup-a",
        1,
        EventKind::UnknownPresence,
        EventState::Witnessed,
        "zone:front",
    )?;
    let d_a = engine.evaluate_and_enqueue(&ev_a, root, ev_a.revision_digest(), t_half2);
    assert!(matches!(
        d_a.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    assert!(engine.has_active_half_open_probe(&rule.rule_id));
    let mut dup_second = after_open;
    dup_second.is_half_open_probe = true;
    assert!(engine.requeue_pending_front(dup_second));
    assert_eq!(engine.pending_count(), 2);
    assert!(dispatcher.has_due_work(&engine, t_half2));

    let rep_single = dispatcher.dispatch_batch(
        &mut engine,
        &mut journal,
        Some(&vault),
        &FailingDnsResolver,
        &mut entropy,
        TimestampNs(t_half2),
        &never_cancelled,
        |_| None,
    );
    assert_eq!(rep_single.attempted, 1, "{rep_single:?}");
    assert_eq!(engine.pending_count(), 1);
    let leftover = engine
        .pop_pending()
        .ok_or("expected second intent deferred")?;
    assert!(!leftover.is_half_open_probe);

    // 4. IPv6 webhook `build_standing_secret_cx` matches `ValidatedHttpsUrl::canonical_endpoint_scope`.
    let mut ipv6_intent = leftover;
    ipv6_intent.webhook_url = "https://[2001:DB8::1]:8443/alerts/hook".to_owned();
    let expected_scope =
        ValidatedHttpsUrl::parse_production(&ipv6_intent.webhook_url)?.canonical_endpoint_scope();
    assert_eq!(expected_scope, "https://[2001:db8::1]:8443/alerts/hook");
    let secret_cx = build_standing_secret_cx("principal:p4", &ipv6_intent, TimestampNs(t_half2))?;
    assert_eq!(secret_cx.scope().endpoint_scope(), expected_scope);

    let _ = fs::remove_dir_all(&tmp);
    Ok(())
}

mod dispatch_authority {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use fss_vault::{
        FetchedSecret, LabEntropy, LocalEncryptedVault, SecretBackendKind, SecretBytes,
        SecretError, SecretHandle,
    };

    use super::*;
    use crate::storage::notification_authority::tests::NativeAlertFixture;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const START_NS: i128 = 1_760_500_000_000_000_000;

    struct CountingVault {
        inner: LocalEncryptedVault<LabEntropy>,
        fetches: AtomicUsize,
    }

    impl SecretStore for CountingVault {
        fn backend_kind(&self) -> SecretBackendKind {
            self.inner.backend_kind()
        }

        fn store(
            &mut self,
            cx: &SecretAccessCx,
            id: &SecretId,
            value: SecretBytes,
        ) -> Result<SecretHandle, SecretError> {
            self.inner.store(cx, id, value)
        }

        fn fetch(&self, cx: &SecretAccessCx, id: &SecretId) -> Result<FetchedSecret, SecretError> {
            self.fetches.fetch_add(1, Ordering::SeqCst);
            self.inner.fetch(cx, id)
        }

        fn rotate(
            &mut self,
            cx: &SecretAccessCx,
            id: &SecretId,
            value: SecretBytes,
        ) -> Result<SecretHandle, SecretError> {
            self.inner.rotate(cx, id, value)
        }

        fn revoke(
            &mut self,
            cx: &SecretAccessCx,
            id: &SecretId,
        ) -> Result<SecretHandle, SecretError> {
            self.inner.revoke(cx, id)
        }

        fn list_handles(&self, cx: &SecretAccessCx) -> Result<Vec<SecretHandle>, SecretError> {
            self.inner.list_handles(cx)
        }
    }

    #[derive(Default)]
    struct CountingFailingDns {
        calls: AtomicUsize,
    }

    impl DnsResolver for CountingFailingDns {
        fn resolve(
            &self,
            hostname: &str,
            port: u16,
            now: TimestampNs,
        ) -> Result<fss_reference::notify::DnsResolutionReceipt, NotifyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            FailingDnsResolver.resolve(hostname, port, now)
        }
    }

    struct GuardedDispatchFixture {
        rule: StandingAlertRule,
        engine: StandingAlertEngine,
        intent: StandingAlertIntent,
        dispatcher: StandingAlertDispatcher,
        vault: CountingVault,
        dns: CountingFailingDns,
        entropy: LabEntropy,
        journal: DurableEffectJournal,
        visual_attempts: Vec<OperationId>,
        visuals: VecDeque<H3VisualAttachment>,
        authority_active: AtomicBool,
        authority_calls: usize,
        // Drop open journal/vault owners before the native fixture removes its directory.
        native: NativeAlertFixture,
    }

    impl GuardedDispatchFixture {
        fn new(circuit_threshold: u32) -> TestResult<Self> {
            let native = NativeAlertFixture::new()?;
            let mut rule = sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?;
            rule.zones = BTreeSet::from(["yard".to_owned()]);
            rule.pin_spki = Some(ContentDigest::sha256(b"guarded-standing-alert-pin"));
            rule.visual_approval = Some(ContentDigest::sha256(b"guarded-visual-approval"));
            rule.circuit_breaker_threshold = circuit_threshold;
            rule.approval_digest = rule.commitment_digest();
            rule.validate_structure("guarded_dispatch_test")?;
            let mut engine = StandingAlertEngine::new(vec![rule.clone()]);
            // This fixture owns a real committed native event, source GOPs and event pins.
            // Retained-proof admission has separate tests; these exercise its later effect.
            let decisions = engine.evaluate_and_enqueue(
                &native.event,
                native.storage.head_snapshot()?.state_root,
                native.event.revision_digest(),
                START_NS,
            );
            let [StandingAlertDecision::Dispatch(intent)] = decisions.as_slice() else {
                return Err("native event did not enqueue one standing alert".into());
            };
            let intent = intent.as_ref().clone();
            let vault = CountingVault {
                inner: build_pass3_vault(
                    native.root(),
                    &rule.target_id,
                    "https://hooks.example.test:443/fss",
                    &rule.secret_id,
                    TimestampNs(START_NS),
                )?,
                fetches: AtomicUsize::new(0),
            };
            let journal = StandingAlertDispatcher::open_journal(native.root())?;
            Ok(Self {
                rule,
                engine,
                intent,
                dispatcher: StandingAlertDispatcher::new("principal:p3")
                    .with_retry_delays(1_000, 10_000),
                vault,
                dns: CountingFailingDns::default(),
                entropy: LabEntropy::from_seed([0x94; 32]),
                journal,
                visual_attempts: Vec::new(),
                visuals: VecDeque::new(),
                authority_active: AtomicBool::new(false),
                authority_calls: 0,
                native,
            })
        }

        fn step(&mut self, now_ns: i128) -> StandingAlertDispatchReport {
            self.step_with_authority(now_ns, &|| false, |native, intent, action| {
                native.storage.with_standing_alert_authority(
                    intent,
                    native.regions.storage_ledger_cx(),
                    native.regions.region_tree(),
                    action,
                )
            })
        }

        fn step_with_authority(
            &mut self,
            now_ns: i128,
            is_cancelled: &(dyn Fn() -> bool + Sync),
            mut authority: impl FnMut(
                &NativeAlertFixture,
                &StandingAlertIntent,
                &mut dyn FnMut() -> StandingAlertAttempt,
            ) -> Result<StandingAlertAttempt, DaemonError>,
        ) -> StandingAlertDispatchReport {
            let native = &self.native;
            let active = &self.authority_active;
            let authority_calls = &mut self.authority_calls;
            let visual_attempts = &mut self.visual_attempts;
            let visuals = &mut self.visuals;
            self.dispatcher.dispatch_batch_with_authority(
                &mut self.engine,
                &mut self.journal,
                Some(&self.vault),
                &self.dns,
                &mut self.entropy,
                TimestampNs(now_ns),
                is_cancelled,
                |intent| {
                    assert!(
                        active.load(Ordering::SeqCst),
                        "visual access escaped the authority owner"
                    );
                    visual_attempts.push(intent.operation_id.clone());
                    visuals.pop_front()
                },
                |intent, action| {
                    *authority_calls += 1;
                    assert!(!active.swap(true, Ordering::SeqCst));
                    let result = authority(native, intent, action);
                    active.store(false, Ordering::SeqCst);
                    result
                },
            )
        }

        fn counts(&self) -> (usize, usize, usize) {
            (
                self.visual_attempts.len(),
                self.dns.calls.load(Ordering::SeqCst),
                self.vault.fetches.load(Ordering::SeqCst),
            )
        }

        fn journal_bytes(&self) -> TestResult<Vec<u8>> {
            Ok(fs::read(
                self.native.root().join("effects/standing_alerts.fssj"),
            )?)
        }

        fn next_retry(&self) -> TestResult<&ScheduledStandingRetry> {
            Ok(self.dispatcher.retry_queue.front().ok_or("missing retry")?)
        }

        fn circuit(&self) -> TestResult<CircuitState> {
            Ok(self
                .engine
                .runtime
                .get(&self.rule.rule_id)
                .ok_or("missing rule runtime")?
                .circuit)
        }

        fn assert_first_pre_send_failure(&self, report: StandingAlertDispatchReport) -> TestResult {
            assert_eq!(report.attempted, 1, "{report:?}");
            assert_eq!(report.failed_before_send, 1, "{report:?}");
            assert_eq!(report.retry_scheduled, 1, "{report:?}");
            assert_eq!(report.skipped_authority, 0, "{report:?}");
            assert_eq!(self.dispatcher.pending_retry_count(), 1);
            assert_eq!(self.dns.calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                self.visual_attempts.as_slice(),
                std::slice::from_ref(&self.intent.operation_id)
            );
            assert_eq!(
                self.journal
                    .operation(&self.intent.operation_id)
                    .ok_or("missing failed operation")?
                    .state
                    .as_str(),
                "failed"
            );
            assert_eq!(self.next_retry()?.attempt, 1);
            assert_eq!(
                self.next_retry()?.last_operation_id,
                self.intent.operation_id
            );
            Ok(())
        }
    }

    fn assert_terminal_authority_refusal(report: StandingAlertDispatchReport) {
        assert_eq!(report.attempted, 0, "{report:?}");
        assert_eq!(report.skipped_authority, 1, "{report:?}");
        assert_eq!(report.failed_before_send, 0, "{report:?}");
        assert_eq!(report.retry_scheduled, 0, "{report:?}");
        assert_eq!(report.indeterminate, 0, "{report:?}");
        assert_eq!(report.deferred_remaining, 0, "{report:?}");
    }

    #[test]
    fn full_retry_queue_preserves_an_older_breaker_deferred_attempt() -> TestResult {
        let f = NativeAlertFixture::new()?;
        let mut rules = Vec::new();
        for name in ["pair", "parked", "fresh"] {
            let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
            rule.rule_id = format!("rule:{name}");
            rule.zones = BTreeSet::from([format!("zone:{name}")]);
            rule.pin_spki = Some(ContentDigest::sha256(b"retry-queue"));
            rule.circuit_breaker_threshold = 3;
            rule.approval_digest = rule.commitment_digest();
            rule.validate_structure("retry_queue")?;
            rules.push(rule);
        }
        let vault = build_pass3_vault(
            f.root(),
            &rules[0].target_id,
            "https://hooks.example.test:443/fss",
            &rules[0].secret_id,
            TimestampNs(START_NS),
        )?;
        let mut journal = StandingAlertDispatcher::open_journal(f.root())?;
        let mut engine = StandingAlertEngine::new(rules);
        let mut entropy = LabEntropy::from_seed([0xc1; 32]);
        let delay = 5_000_000_000_000;
        let mut dispatcher =
            StandingAlertDispatcher::new("principal:p3").with_retry_delays(delay, delay);
        let spacing = 61_000_000_000_i128;
        let mut dispatch = |name: &str, index: usize, now: i128| -> TestResult<_> {
            let event = sample_event(
                &format!("evt:pressure:{index}"),
                1,
                EventKind::UnknownPresence,
                EventState::Witnessed,
                &format!("zone:{name}"),
            )?;
            engine.evaluate_and_enqueue(
                &event,
                ContentDigest::sha256(b"queue-root"),
                event.revision_digest(),
                now,
            );
            assert_eq!(engine.pending_count(), 1);
            Ok(dispatcher.dispatch_batch(
                &mut engine,
                &mut journal,
                Some(&vault),
                &FailingDnsResolver,
                &mut entropy,
                TimestampNs(now),
                &|| false,
                |_| None,
            ))
        };
        for index in 0..MAX_RETRY_QUEUE_LEN {
            let name = if index < 2 { "pair" } else { "parked" };
            let report = dispatch(name, index, START_NS + index as i128 * spacing)?;
            assert_eq!(report.retry_scheduled, 1, "index={index} {report:?}");
            assert_eq!(report.deferred_remaining, index + 1);
        }
        // Both oldest entries are due. The first trips their shared breaker.
        // The second still owns its retry slot when the fresh DNS attempt fails.
        let now = START_NS + i128::from(delay) + spacing;
        let report = dispatch("fresh", MAX_RETRY_QUEUE_LEN, now)?;
        assert_eq!(report.failed_before_send, 2);
        assert_eq!(report.retry_scheduled, 1);
        assert_eq!(report.retry_queue_full, 1);
        assert_eq!(report.retry_exhausted, 0);
        assert_eq!(report.retry_unconfirmed, 0);
        assert_eq!(report.deferred_remaining, MAX_RETRY_QUEUE_LEN);
        let first = dispatcher
            .retry_queue
            .front()
            .ok_or("lost deferred retry")?;
        assert_eq!(first.base_intent.event_id.as_str(), "evt:pressure:1");
        assert_eq!(first.attempt, 1);
        assert_eq!(first.next_attempt_ns, now);
        assert_eq!(journal.operations().count(), MAX_RETRY_QUEUE_LEN + 2);
        Ok(())
    }

    #[test]
    fn fresh_refusal_precedes_visual_secret_journal_and_dns() -> TestResult {
        let mut f = GuardedDispatchFixture::new(8)?;
        f.native.reject_event()?;
        let journal_before = f.journal_bytes()?;
        assert_terminal_authority_refusal(f.step(START_NS));
        assert_eq!(f.authority_calls, 1);
        assert_eq!(f.counts(), (0, 0, 0));
        assert_eq!(f.journal_bytes()?, journal_before);
        assert!(f.journal.operation(&f.intent.operation_id).is_none());
        assert_eq!(f.engine.pending_count(), 0);
        assert_eq!(f.dispatcher.pending_retry_count(), 0);
        assert_eq!(
            f.circuit()?,
            CircuitState::Closed {
                consecutive_failures: 0
            }
        );
        assert_eq!(f.engine.indeterminate_count(), 0);
        Ok(())
    }

    #[test]
    fn queued_retry_rechecks_current_event_privacy_source_and_tombstones() -> TestResult {
        for invalidation in ["event", "privacy", "root", "deleted", "corrupt"] {
            let mut f = GuardedDispatchFixture::new(8)?;
            let first = f.step(START_NS);
            f.assert_first_pre_send_failure(first)?;
            let due_at = f.next_retry()?.next_attempt_ns;
            let (retry_operation, _) = derive_standing_retry_ids(&f.intent, 1)
                .map_err(|_| "cannot derive retry identity")?;
            let counts_before = f.counts();
            let journal_before = f.journal_bytes()?;
            let circuit_before = f.circuit()?;
            match invalidation {
                "event" => f.native.reject_event()?,
                "privacy" => f.native.change_privacy()?,
                "root" => f.native.lose_source_root()?,
                "deleted" => f.native.delete_source()?,
                "corrupt" => f.native.corrupt_source()?,
                _ => return Err("unknown invalidation".into()),
            }
            let report = f.step(due_at);
            assert_terminal_authority_refusal(report);
            assert_eq!(f.authority_calls, 2, "{invalidation}");
            assert_eq!(f.counts(), counts_before, "{invalidation}");
            assert_eq!(f.journal_bytes()?, journal_before, "{invalidation}");
            assert!(
                f.journal.operation(&retry_operation).is_none(),
                "{invalidation}"
            );
            assert_eq!(f.circuit()?, circuit_before, "{invalidation}");
            assert_eq!(f.engine.pending_count(), 0, "{invalidation}");
            assert_eq!(f.dispatcher.pending_retry_count(), 0, "{invalidation}");
            assert_eq!(f.engine.indeterminate_count(), 0, "{invalidation}");
        }
        Ok(())
    }

    #[test]
    fn unchanged_authority_survives_head_progress_and_refreshes_retry_visuals() -> TestResult {
        use fss_codec_jpeg_encode::{
            EncodeBudget, EncodeConfig, EncodeLimits, PixelFormat, encode_jpeg,
        };

        let mut f = GuardedDispatchFixture::new(8)?;
        let import = f.native.proof()?.source_digests()[0];
        let frame = f.native.frames.first().ok_or("missing native frame")?;
        let source = frame.source_digest;
        let sensor = frame.sensor_id.to_string();
        for value in [80_u8, 160_u8] {
            let mut rgb = vec![value; 32 * 32 * 3];
            for y in 0..16 {
                for x in 0..16 {
                    let pixel = (y * 32 + x) * 3;
                    rgb[pixel..pixel + 3].fill(0);
                }
            }
            let limits = EncodeLimits {
                maximum_dimension: 64,
                maximum_pixels: 4_096,
                maximum_output_bytes: 65_536,
            };
            let mut budget = EncodeBudget::new(limits.work_bound(PixelFormat::Rgb));
            let encoded = encode_jpeg(
                32,
                32,
                &rgb,
                ContentDigest::sha256(&rgb).bytes(),
                EncodeConfig {
                    quality: 85,
                    format: PixelFormat::Rgb,
                },
                &limits,
                &mut budget,
            )?;
            f.visuals.push_back(H3VisualAttachment::build_redacted(
                import,
                source,
                &sensor,
                ContentDigest::sha256(b"guarded-test-redaction:0,0,16,16"),
                32,
                32,
                encoded.into_bytes(),
            )?);
        }
        let first = f.step(START_NS);
        f.assert_first_pre_send_failure(first)?;
        assert_eq!(f.visuals.len(), 1);
        let due_at = f.next_retry()?.next_attempt_ns;
        let (retry_operation, _) =
            derive_standing_retry_ids(&f.intent, 1).map_err(|_| "cannot derive retry identity")?;
        f.native.advance_head()?;
        assert_ne!(
            f.native.storage.head_snapshot()?.state_root,
            f.intent.event_root,
            "the retry must tolerate unrelated canonical progress"
        );
        let report = f.step(due_at);
        assert_eq!(report.attempted, 1, "{report:?}");
        assert_eq!(report.failed_before_send, 1, "{report:?}");
        assert_eq!(report.retry_scheduled, 1, "{report:?}");
        assert_eq!(report.skipped_authority, 0, "{report:?}");
        assert_eq!(
            f.visual_attempts,
            [f.intent.operation_id.clone(), retry_operation.clone()]
        );
        assert!(
            f.visuals.is_empty(),
            "the retry must resolve a fresh visual"
        );
        assert_eq!(f.dns.calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            f.journal
                .operation(&retry_operation)
                .ok_or("missing retried operation")?
                .state
                .as_str(),
            "failed"
        );
        assert_eq!(f.next_retry()?.attempt, 2);

        // A still-valid event does not override a subsequently revoked standing rule.
        let next_due = f.next_retry()?.next_attempt_ns;
        let mut revoked = f.rule.clone();
        revoked.revoked = true;
        f.engine.reload_rules(vec![revoked]);
        let journal_before = f.journal_bytes()?;
        let counts_before = f.counts();
        let authority_calls_before = f.authority_calls;
        let report = f.step(next_due);
        assert_eq!(report.skipped_revoked, 1, "{report:?}");
        assert_eq!(report.attempted, 0, "{report:?}");
        assert_eq!(report.skipped_authority, 0, "{report:?}");
        assert_eq!(f.dispatcher.pending_retry_count(), 0);
        assert_eq!(f.authority_calls, authority_calls_before);
        assert_eq!(f.counts(), counts_before);
        assert_eq!(f.journal_bytes()?, journal_before);
        Ok(())
    }

    #[test]
    fn authority_refusal_releases_a_due_half_open_retry_without_network_penalty() -> TestResult {
        let mut f = GuardedDispatchFixture::new(1)?;
        let first = f.step(START_NS);
        f.assert_first_pre_send_failure(first)?;
        let due_at = START_NS + i128::from(f.rule.circuit_breaker_cooldown_ns);
        assert!(f.engine.is_circuit_open(&f.rule.rule_id, START_NS + 1));
        f.native.change_privacy()?;
        let journal_before = f.journal_bytes()?;
        let counts_before = f.counts();
        assert_terminal_authority_refusal(f.step(due_at));
        assert_eq!(
            f.circuit()?,
            CircuitState::HalfOpen {
                probe_in_flight: false
            }
        );
        assert!(!f.engine.has_active_half_open_probe(&f.rule.rule_id));
        assert_eq!(f.dispatcher.pending_retry_count(), 0);
        assert_eq!(f.counts(), counts_before);
        assert_eq!(f.journal_bytes()?, journal_before);
        Ok(())
    }

    #[test]
    fn cancellation_during_authority_preserves_fresh_and_retry_attempts() -> TestResult {
        for was_retry in [false, true] {
            let mut f = GuardedDispatchFixture::new(8)?;
            if was_retry {
                let first = f.step(START_NS);
                f.assert_first_pre_send_failure(first)?;
            }
            let prior_retry = f.dispatcher.retry_queue.front().cloned();
            let due_at = prior_retry
                .as_ref()
                .map_or(START_NS, |entry| entry.next_attempt_ns);
            let counts_before = f.counts();
            let journal_before = f.journal_bytes()?;
            let circuit_before = f.circuit()?;
            let cancelled = AtomicBool::new(false);
            let probe = || cancelled.load(Ordering::SeqCst);
            let report = f.step_with_authority(due_at, &probe, |_, _, _| {
                cancelled.store(true, Ordering::SeqCst);
                Err(DaemonError::InvalidConfig {
                    detail: "cancelled during standing authority verification".to_owned(),
                })
            });
            assert_eq!(report.attempted, 0, "{report:?}");
            assert_eq!(report.skipped_authority, 0, "{report:?}");
            assert_eq!(report.failed_before_send, 0, "{report:?}");
            assert_eq!(report.retry_scheduled, 0, "{report:?}");
            assert_eq!(report.indeterminate, 0, "{report:?}");
            assert_eq!(report.deferred_remaining, 1, "{report:?}");
            assert_eq!(f.counts(), counts_before);
            assert_eq!(f.journal_bytes()?, journal_before);
            assert_eq!(f.circuit()?, circuit_before);
            if let Some(before) = prior_retry {
                let after = f.next_retry()?;
                assert_eq!(after.attempt, before.attempt);
                assert_eq!(after.last_operation_id, before.last_operation_id);
                assert_eq!(after.base_intent, before.base_intent);
                assert_eq!(f.engine.pending_count(), 0);
            } else {
                assert_eq!(f.engine.pending_intents.front(), Some(&f.intent));
                assert_eq!(f.dispatcher.pending_retry_count(), 0);
            }
            // Only a later real pre-send attempt may spend the next retry ordinal.
            cancelled.store(false, Ordering::SeqCst);
            let resumed = f.step_with_authority(due_at, &probe, |native, intent, action| {
                native.storage.with_standing_alert_authority(
                    intent,
                    native.regions.storage_ledger_cx(),
                    native.regions.region_tree(),
                    action,
                )
            });
            assert_eq!(resumed.attempted, 1, "{resumed:?}");
            assert_eq!(resumed.failed_before_send, 1, "{resumed:?}");
            assert_eq!(resumed.retry_scheduled, 1, "{resumed:?}");
            assert_eq!(f.next_retry()?.attempt, if was_retry { 2 } else { 1 });
            assert_eq!(f.engine.indeterminate_count(), 0);
        }
        Ok(())
    }
}

#[test]
fn retained_latest_revision_admits_after_stale_epoch_revision_without_spending_budget()
-> Result<(), Box<dyn std::error::Error>> {
    let mut topology = SiteTopologyRegistry::new("site:standing-revision-order");
    for index in 0..2 {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: format!("sensor:revision-{index}"),
            failure_domains: BTreeSet::from([format!("power:revision-{index}")]),
            homography: None,
            zones: BTreeSet::from(["zone:front".to_owned()]),
        });
    }
    topology.add_shared_zone(SharedZoneOverlap {
        zone_id: "zone:front".to_owned(),
        cameras: BTreeSet::from([
            "sensor:revision-0".to_owned(),
            "sensor:revision-1".to_owned(),
        ]),
        max_separation_ns: 1_000,
    });
    let mut config = LiveCorroborationConfig::default_config()?;
    config.fusion = config.fusion.with_calibration(
        "person",
        ScoreCalibration::from_counts(
            "cal:standing-revision",
            &[0, 500_000],
            &[(1, 999), (999, 1)],
        )?,
    );
    let mut live = LiveCorroborationEngine::new(topology, config)?;
    let observation =
        |sensor: u8, ordinal: u8| -> Result<LiveObservation, Box<dyn std::error::Error>> {
            let start = 100 + i128::from(ordinal) * 20;
            Ok(LiveObservation {
                sensor_id: format!("sensor:revision-{sensor}"),
                stream_id: format!("stream:revision-{sensor}:g1"),
                zone_id: "zone:front".to_owned(),
                track_id: 1,
                foot_px: None,
                class_label: "person".to_owned(),
                score_ppm: 950_000,
                bounded_capture: BoundedCaptureInterval::new(
                    start,
                    start + 10,
                    ClockBasis::AuthenticatedNtp,
                )?,
                source_capsule_digest: ContentDigest::sha256(
                    format!("revision-source:{sensor}:{ordinal}").as_bytes(),
                ),
                model_receipt_digest: ContentDigest::sha256(
                    format!("revision-model:{sensor}:{ordinal}").as_bytes(),
                ),
                cascade_receipt_digest: ContentDigest::sha256(
                    format!("revision-cascade:{sensor}:{ordinal}").as_bytes(),
                ),
            })
        };
    let scope_a = ContentDigest::sha256(b"revision-camera-a-generation1-model1");
    let scope_b = ContentDigest::sha256(b"revision-camera-b-generation1-model1");
    assert!(
        live.ingest_tracked_observation(observation(0, 0)?, scope_a)?
            .is_empty()
    );
    let first = live.ingest_tracked_observation(observation(1, 0)?, scope_b)?;
    let [first] = first.as_slice() else {
        return Err("expected first tracked incident revision".into());
    };
    let second = live.ingest_tracked_observation(observation(0, 1)?, scope_a)?;
    let [second] = second.as_slice() else {
        return Err("expected one tracked incident successor".into());
    };
    let old_event = first.outcome.event().ok_or("missing first event")?;
    let current_event = second.outcome.event().ok_or("missing successor event")?;
    assert_eq!(current_event.event_id, old_event.event_id);
    assert_eq!(old_event.revision, 1);
    assert_eq!(current_event.revision, 2);
    assert_eq!(current_event.supersedes, Some(old_event.revision_digest()));
    assert_eq!(current_event.state, EventState::Corroborated);
    EventHypothesis::verify_chain(&[old_event.clone(), current_event.clone()])?;

    let mut rule = sample_rule(AlertPolicyBasis::CorroboratedTwoSensor)?;
    rule.burst_capacity = 1;
    rule.approval_digest = rule.commitment_digest();
    let rule_id = rule.rule_id.clone();
    let mut alerts = StandingAlertEngine::new(vec![rule]);
    let published_head = ContentDigest::sha256(b"whole-epoch-current-head");
    assert_retained_suppression(
        &alerts.evaluate_retained_and_enqueue(
            old_event,
            published_head,
            current_event.revision_digest(),
            first.retained_proof(),
            1_000,
        ),
        SuppressionReason::InvalidRetainedEvidence,
    );
    assert!(alerts.runtime.is_empty());
    assert!(alerts.cooldowns.is_empty());
    assert!(alerts.dispatched_set.is_empty());
    assert_eq!(alerts.pending_count(), 0);
    assert_eq!(alerts.total_admitted(), 0);

    let decisions = alerts.evaluate_retained_and_enqueue(
        current_event,
        published_head,
        current_event.revision_digest(),
        second.retained_proof(),
        1_000,
    );
    assert!(matches!(
        decisions.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    assert_eq!(alerts.total_admitted(), 1);
    assert_eq!(alerts.pending_count(), 1);
    assert_eq!(
        alerts
            .pending_intents
            .front()
            .ok_or("latest event was not queued")?
            .event_revision,
        2
    );
    assert_eq!(
        alerts
            .runtime
            .get(&rule_id)
            .ok_or("missing runtime")?
            .tokens,
        0
    );
    assert_eq!(alerts.cooldowns.len(), 1);
    assert_eq!(alerts.dispatched_set.len(), 1);
    Ok(())
}

#[test]
fn single_sensor_preflight_uses_admission_predicates_without_spending_state()
-> Result<(), Box<dyn std::error::Error>> {
    let mut rule = sample_rule(AlertPolicyBasis::OperatorStandingSingleSensorRule)?;
    rule.kinds = BTreeSet::from(["perimeter_breach".to_owned()]);
    rule.burst_capacity = 1;
    rule.cooldown_ns = MIN_ALERT_COOLDOWN_NS;
    rule.refill_period_ns = 60_000_000_000;
    rule.approval_digest = rule.commitment_digest();
    let mut engine = StandingAlertEngine::new(vec![rule.clone()]);
    let first = EventId::parse("evt:single:preflight:first")?;
    let next = EventId::parse("evt:single:preflight:next")?;
    let later = EventId::parse("evt:single:preflight:later")?;
    let zones = vec!["zone:front".to_owned()];
    let now = 1_000_i128;
    let before = format!("{engine:?}");
    for _ in 0..3 {
        assert!(engine.could_admit_single_sensor_witness(
            &first,
            EventKind::PerimeterBreach,
            &zones,
            now,
        ));
    }
    assert!(!engine.could_admit_single_sensor_witness(
        &first,
        EventKind::UnknownPresence,
        &zones,
        now,
    ));
    assert!(!engine.could_admit_single_sensor_witness(
        &first,
        EventKind::PerimeterBreach,
        &["zone:elsewhere".to_owned()],
        now,
    ));
    assert_eq!(format!("{engine:?}"), before);

    let root = ContentDigest::sha256(b"preflight-source-authority");
    let witness = ContentDigest::sha256(b"preflight-witness");
    let decisions = engine.evaluate_single_sensor_witness_and_enqueue(
        &first,
        EventKind::PerimeterBreach,
        &zones,
        root,
        witness,
        now,
    );
    assert!(matches!(
        decisions.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    let before = format!("{engine:?}");
    assert!(!engine.could_admit_single_sensor_witness(
        &next,
        EventKind::PerimeterBreach,
        &zones,
        now + 1,
    ));
    // Past cooldown but before refill: an empty bucket still withholds source preparation.
    assert!(!engine.could_admit_single_sensor_witness(
        &next,
        EventKind::PerimeterBreach,
        &zones,
        now + i128::from(rule.cooldown_ns),
    ));
    let refill_at = now + i128::from(rule.refill_period_ns);
    assert!(!engine.could_admit_single_sensor_witness(
        &first,
        EventKind::PerimeterBreach,
        &zones,
        refill_at,
    ));
    assert!(engine.could_admit_single_sensor_witness(
        &next,
        EventKind::PerimeterBreach,
        &zones,
        refill_at,
    ));
    assert_eq!(
        format!("{engine:?}"),
        before,
        "preflight must not apply projected refill"
    );
    let decisions = engine.evaluate_single_sensor_witness_and_enqueue(
        &next,
        EventKind::PerimeterBreach,
        &zones,
        root,
        witness,
        refill_at,
    );
    assert!(matches!(
        decisions.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));

    let ready_at = refill_at + i128::from(rule.refill_period_ns);
    let pending = engine
        .pending_intents
        .front()
        .ok_or("missing pending witness")?
        .clone();
    engine
        .pending_intents
        .resize(MAX_PENDING_STANDING_ALERTS, pending);
    let before = format!("{engine:?}");
    assert!(!engine.could_admit_single_sensor_witness(
        &later,
        EventKind::PerimeterBreach,
        &zones,
        ready_at,
    ));
    assert_eq!(format!("{engine:?}"), before);
    engine.pending_intents.clear();
    for circuit in [
        CircuitState::Open {
            reopen_at_ns: ready_at + 1,
        },
        CircuitState::HalfOpen {
            probe_in_flight: true,
        },
    ] {
        engine
            .runtime
            .get_mut(&rule.rule_id)
            .ok_or("missing runtime")?
            .circuit = circuit;
        let before = format!("{engine:?}");
        assert!(!engine.could_admit_single_sensor_witness(
            &later,
            EventKind::PerimeterBreach,
            &zones,
            ready_at,
        ));
        assert_eq!(format!("{engine:?}"), before);
    }
    engine
        .runtime
        .get_mut(&rule.rule_id)
        .ok_or("missing runtime")?
        .circuit = CircuitState::Open {
        reopen_at_ns: ready_at - 1,
    };
    let before = format!("{engine:?}");
    assert!(engine.could_admit_single_sensor_witness(
        &later,
        EventKind::PerimeterBreach,
        &zones,
        ready_at,
    ));
    assert_eq!(
        format!("{engine:?}"),
        before,
        "preflight must not claim the half-open probe"
    );
    let decisions = engine.evaluate_single_sensor_witness_and_enqueue(
        &later,
        EventKind::PerimeterBreach,
        &zones,
        root,
        witness,
        ready_at,
    );
    assert!(matches!(
        decisions.as_slice(),
        [StandingAlertDecision::Dispatch(_)]
    ));
    assert!(engine.has_active_half_open_probe(&rule.rule_id));
    assert_eq!(engine.total_admitted(), 3);
    assert_eq!(engine.pending_count(), 1);
    Ok(())
}
