#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T02` (`fss-rc-bridge-epic-tzu2o.12`): Adversarial failure-domain hull corroboration,
//! single-camera disclosure labeling, storm rate-limit saturation, and lost-ACK `Indeterminate`
//! pin tests for `StandingAlertEngine` (`RC-16`).

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{
    CaptureInterval, ContentDigest, DecisionPath, EventEvidence, EventHypothesis, EventId,
    EventKind, EventState, EvidenceClass, EvidenceEdgeRelation, ProbabilityInterval, TimestampNs,
};
use fss_daemon::{
    AlertPolicyBasis, SINGLE_SENSOR_ALERT_PREFIX, StandingAlertDecision, StandingAlertEngine,
    StandingAlertRule, StandingDeliveryOutcome, SuppressionReason, escape_json,
};
use fss_fusion::ScoreCalibration;
use fss_reference::ingest::live_corroborate::{
    BoundedCaptureInterval, CameraTopologyEntry, ClockBasis, LiveCorroborationConfig,
    LiveCorroborationDecision, LiveCorroborationEngine, LiveObservation, SharedZoneOverlap,
    SiteTopologyRegistry,
};
use fss_vault::SecretId;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rc-t02-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t02_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.12\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json(test_name),
            escape_json(step_id),
            escape_json(correlation_id),
            escape_json(plane),
            escape_json(&input_digest),
            escape_json(&output_digest),
            escape_json(outcome),
            escape_json(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn build_rule(
    rule_id: &str,
    basis: AlertPolicyBasis,
    burst_capacity: u32,
    cooldown_ns: u64,
) -> TestResult<StandingAlertRule> {
    let mut rule = StandingAlertRule {
        rule_id: rule_id.to_owned(),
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
        cooldown_ns,
        burst_capacity,
        refill_period_ns: 60_000_000_000,
        max_retries: 3,
        circuit_breaker_threshold: 2,
        circuit_breaker_cooldown_ns: 30_000_000_000,
        timeout_ms: 5_000,
        include_feedback_link: true,
        approval_digest: ContentDigest::sha256(b"placeholder"),
    };
    rule.approval_digest = rule.commitment_digest();
    rule.validate_structure("rc_t02")?;
    Ok(rule)
}

fn build_event_with_evidence(
    id: &str,
    state: EventState,
    edges: &[(&str, EvidenceClass)],
) -> TestResult<EventHypothesis> {
    let event_id = EventId::parse(id)?;
    let evidence = edges
        .iter()
        .enumerate()
        .map(|(idx, (domain, class))| EventEvidence {
            digest: ContentDigest::sha256(format!("{id}:{idx}:{domain}").as_bytes()),
            class: *class,
            failure_domain: (*domain).to_owned(),
            supports: true,
            relation: EvidenceEdgeRelation::Supports,
            capsule_digest: None,
            identity_digest: None,
        })
        .collect();
    Ok(EventHypothesis {
        schema: EventHypothesis::SCHEMA.to_owned(),
        event_id,
        revision: 1,
        supersedes: None,
        state,
        kind: EventKind::UnknownPresence,
        interval: CaptureInterval::point(TimestampNs(10_000)),
        uncertainty_reason: None,
        zone_ids: vec!["zone:front".to_owned()],
        track_ids: Vec::new(),
        probability: ProbabilityInterval::new(0.25, 0.85)?,
        evidence,
        model_receipts: Vec::new(),
        decision_path: DecisionPath {
            policy_generation: ContentDigest::sha256(b"rc-t02-policy"),
            fingerprint: ContentDigest::sha256(format!("dp:{id}").as_bytes()),
            abstained: false,
            abstention_reason: None,
        },
    })
}

fn run_retained_corroboration(
    domain_sets: &[&[&str]],
    tag: &str,
) -> TestResult<LiveCorroborationDecision> {
    let mut topology = SiteTopologyRegistry::new("site:rc-t02-disjoint");
    for (index, domains) in domain_sets.iter().enumerate() {
        topology.register_camera(CameraTopologyEntry {
            sensor_id: format!("sensor:cam-{index}"),
            failure_domains: domains.iter().map(|d| (*d).to_owned()).collect(),
            homography: None,
            zones: BTreeSet::from(["zone:front".to_owned()]),
        });
    }
    topology.add_shared_zone(SharedZoneOverlap {
        zone_id: "zone:front".to_owned(),
        cameras: BTreeSet::from(["sensor:cam-0".to_owned(), "sensor:cam-1".to_owned()]),
        max_separation_ns: 1_000,
    });
    let mut config = LiveCorroborationConfig::default_config()?;
    config.fusion = config.fusion.with_calibration(
        "person",
        ScoreCalibration::from_counts("cal:rc-t02", &[0, 500_000], &[(1, 999), (999, 1)])?,
    );
    let mut engine = LiveCorroborationEngine::new(topology, config)?;
    let make_obs = |index: usize| -> TestResult<LiveObservation> {
        Ok(LiveObservation {
            sensor_id: format!("sensor:cam-{index}"),
            stream_id: "stream:main".to_owned(),
            zone_id: "zone:front".to_owned(),
            track_id: 1,
            foot_px: None,
            class_label: "person".to_owned(),
            score_ppm: 950_000,
            bounded_capture: BoundedCaptureInterval::new(100, 110, ClockBasis::AuthenticatedNtp)?,
            source_capsule_digest: ContentDigest::sha256(format!("src:{tag}:{index}").as_bytes()),
            model_receipt_digest: ContentDigest::sha256(format!("mdl:{tag}:{index}").as_bytes()),
            cascade_receipt_digest: ContentDigest::sha256(format!("csc:{tag}:{index}").as_bytes()),
        })
    };
    let _ = engine.ingest_observation(make_obs(0)?)?;
    let decisions = engine.ingest_observation(make_obs(1)?)?;
    let [decision] = decisions.as_slice() else {
        return Err("expected single LiveCorroborationDecision".into());
    };
    Ok(decision.clone())
}

#[test]
fn rc_t02_single_camera_labeling_and_two_sensor_refusal() -> TestResult {
    let test_name = "rc_t02_single_camera_labeling";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let single_ev = build_event_with_evidence(
        "evt:t02:single",
        EventState::Witnessed,
        &[(
            "sensor:front|power:poe-1|net:vlan-1|model:yolox-v1",
            EvidenceClass::Observed,
        )],
    )?;
    let root = ContentDigest::sha256(b"t02-root-single");

    // Default CorroboratedTwoSensor rule MUST refuse single-camera event.
    let mut strict_engine = StandingAlertEngine::new(vec![build_rule(
        "rule:strict",
        AlertPolicyBasis::CorroboratedTwoSensor,
        4,
        1_000_000_000,
    )?]);
    let strict_dec =
        strict_engine.evaluate_and_enqueue(&single_ev, root, single_ev.revision_digest(), 1_000);
    let refused = matches!(
        strict_dec.as_slice(),
        [StandingAlertDecision::Suppressed {
            reason: SuppressionReason::RequiresCorroboration,
            ..
        }]
    );
    if !refused {
        return Err(format!("expected RequiresCorroboration, got {strict_dec:?}").into());
    }

    // Owner-signed single-camera standing rule MUST fire labeled `[UNCORROBORATED · 1 camera] `.
    let mut single_engine = StandingAlertEngine::new(vec![build_rule(
        "rule:homeowner-1cam",
        AlertPolicyBasis::OperatorStandingSingleSensorRule,
        4,
        1_000_000_000,
    )?]);
    let single_dec =
        single_engine.evaluate_and_enqueue(&single_ev, root, single_ev.revision_digest(), 1_000);
    let [StandingAlertDecision::Dispatch(intent)] = single_dec.as_slice() else {
        return Err(format!("expected Dispatch for single-cam rule, got {single_dec:?}").into());
    };
    if intent.corroboration != "none_single_sensor"
        || !intent.summary.starts_with(SINGLE_SENSOR_ALERT_PREFIX)
    {
        return Err(format!(
            "unexpected single-cam label: corroboration={} summary={}",
            intent.corroboration, intent.summary
        )
        .into());
    }

    logger.emit(
        test_name,
        "single_cam_policy_and_label",
        "corr:t02:single:1",
        "effect",
        404,
        started.elapsed().as_millis() as u64,
        0,
        single_ev.event_id.as_str().as_bytes(),
        intent.summary.as_bytes(),
        "pass",
        None,
        &format!("corroboration={}", intent.corroboration),
    )?;
    Ok(())
}

#[test]
fn rc_t02_pairwise_disjoint_failure_domain_hull_adversarial_matrix() -> TestResult {
    let test_name = "rc_t02_pairwise_disjoint_hulls";
    let logger = JsonlLogger::open(test_name)?;
    let root = ContentDigest::sha256(b"t02-root-disjoint");

    // 1. Adversarial shared-failure-domain cases (power, network/NVR, model, observer provider,
    //    and transitive bridge camera) MUST NEVER corroborate as `multi_sensor`.
    let shared_cases: &[(&str, &[&[&str]])] = &[
        (
            "shared_power_poe",
            &[
                &[
                    "sensor:cam-0",
                    "power:poe-sw-1",
                    "net:vlan-a",
                    "model:yolox-v1",
                ],
                &[
                    "sensor:cam-1",
                    "power:poe-sw-1",
                    "net:vlan-b",
                    "model:rtdetr-v2",
                ],
            ],
        ),
        (
            "shared_network_nvr",
            &[
                &[
                    "sensor:cam-0",
                    "power:ups-a",
                    "net:nvr-proxy-1",
                    "model:yolox-v1",
                ],
                &[
                    "sensor:cam-1",
                    "power:ups-b",
                    "net:nvr-proxy-1",
                    "model:rtdetr-v2",
                ],
            ],
        ),
        (
            "shared_model_generation",
            &[
                &[
                    "sensor:cam-0",
                    "power:ups-a",
                    "net:vlan-a",
                    "model:yolox-nano-v1",
                ],
                &[
                    "sensor:cam-1",
                    "power:ups-b",
                    "net:vlan-b",
                    "model:yolox-nano-v1",
                ],
            ],
        ),
        (
            "shared_observer_provider",
            &[
                &[
                    "sensor:cam-0",
                    "power:ups-a",
                    "net:vlan-a",
                    "provider:respan-s1",
                ],
                &[
                    "sensor:cam-1",
                    "power:ups-b",
                    "net:vlan-b",
                    "provider:respan-s1",
                ],
            ],
        ),
        (
            "transitive_bridge_camera",
            &[
                &["power:ups-a"],
                &["net:vlan-b"],
                &["power:ups-a", "net:vlan-b"],
            ],
        ),
    ];

    for (idx, (case_name, domains)) in shared_cases.iter().enumerate() {
        let started = Instant::now();
        // A. Retained proof path (LiveCorroborationEngine -> StandingAlertEngine::evaluate_retained_and_enqueue)
        let decision = run_retained_corroboration(domains, case_name)?;
        let event = decision.outcome.event().ok_or("missing event")?;
        let proof = decision.retained_proof().ok_or("missing retained proof")?;
        if event.state == EventState::Corroborated {
            return Err(
                format!("case {case_name} falsely reached EventState::Corroborated").into(),
            );
        }
        let mut engine = StandingAlertEngine::new(vec![build_rule(
            "rule:two-sensor",
            AlertPolicyBasis::CorroboratedTwoSensor,
            4,
            1_000_000_000,
        )?]);
        let res = engine.evaluate_retained_and_enqueue(
            event,
            root,
            event.revision_digest(),
            Some(proof),
            10_000,
        );
        if !matches!(res.as_slice(), [StandingAlertDecision::Suppressed { .. }]) {
            return Err(format!("case {case_name} must be suppressed, got {res:?}").into());
        }

        // B. Compatibility hull path: forged composite failure_domain strings MUST ALSO be refused!
        if domains.len() == 2 {
            let left_str = domains[0].join("|");
            let right_str = domains[1].join("|");
            let forged_ev = build_event_with_evidence(
                &format!("evt:t02:forged:{idx}"),
                EventState::Corroborated,
                &[
                    (left_str.as_str(), EvidenceClass::Observed),
                    (right_str.as_str(), EvidenceClass::Observed),
                ],
            )?;
            let label =
                AlertPolicyBasis::CorroboratedTwoSensor.corroboration_label_for_event(&forged_ev);
            if label == "multi_sensor" {
                return Err(format!(
                    "compatibility hull check laundered shared domain in case {case_name}"
                )
                .into());
            }
            let compat_res =
                engine.evaluate_and_enqueue(&forged_ev, root, forged_ev.revision_digest(), 20_000);
            if !matches!(
                compat_res.as_slice(),
                [StandingAlertDecision::Suppressed {
                    reason: SuppressionReason::RequiresCorroboration,
                    ..
                }]
            ) {
                return Err(format!(
                    "expected RequiresCorroboration on forged composite {case_name}, got {compat_res:?}"
                )
                .into());
            }
        }

        logger.emit(
            test_name,
            case_name,
            &format!("corr:t02:shared:{idx}"),
            "effect",
            505 + idx as u64,
            started.elapsed().as_millis() as u64,
            0,
            case_name.as_bytes(),
            b"suppressed",
            "pass",
            None,
            "shared failure domain refused multi_sensor corroboration",
        )?;
    }

    // 2. Unverified Assertion provenance MUST NEVER count as corroboration even with disjoint strings.
    let assertion_ev = build_event_with_evidence(
        "evt:t02:assertion",
        EventState::Corroborated,
        &[
            ("sensor:cam-a|power:ups-a", EvidenceClass::Assertion),
            ("sensor:cam-b|power:ups-b", EvidenceClass::Assertion),
        ],
    )?;
    if AlertPolicyBasis::CorroboratedTwoSensor.corroboration_label_for_event(&assertion_ev)
        == "multi_sensor"
    {
        return Err("EvidenceClass::Assertion must never corroborate multi_sensor".into());
    }

    // 3. Strictly pairwise-disjoint 2-camera hulls MUST succeed as `multi_sensor`!
    let started = Instant::now();
    let disjoint_domains: &[&[&str]] = &[
        &[
            "sensor:cam-0",
            "power:ups-a",
            "net:vlan-a",
            "model:yolox-v1",
        ],
        &[
            "sensor:cam-1",
            "power:ups-b",
            "net:vlan-b",
            "model:rtdetr-v2",
        ],
    ];
    let disjoint_dec = run_retained_corroboration(disjoint_domains, "disjoint_ok")?;
    let disjoint_ev = disjoint_dec
        .outcome
        .event()
        .ok_or("missing disjoint event")?;
    let disjoint_proof = disjoint_dec
        .retained_proof()
        .ok_or("missing disjoint proof")?;
    let mut engine = StandingAlertEngine::new(vec![build_rule(
        "rule:two-sensor-ok",
        AlertPolicyBasis::CorroboratedTwoSensor,
        4,
        1_000_000_000,
    )?]);
    let admitted = engine.evaluate_retained_and_enqueue(
        disjoint_ev,
        root,
        disjoint_ev.revision_digest(),
        Some(disjoint_proof),
        30_000,
    );
    let [StandingAlertDecision::Dispatch(intent)] = admitted.as_slice() else {
        return Err(format!("expected multi_sensor Dispatch, got {admitted:?}").into());
    };
    if intent.corroboration != "multi_sensor" {
        return Err(format!(
            "expected corroboration=multi_sensor, got {}",
            intent.corroboration
        )
        .into());
    }
    logger.emit(
        test_name,
        "strictly_disjoint_corroborates",
        "corr:t02:disjoint:ok",
        "effect",
        599,
        started.elapsed().as_millis() as u64,
        0,
        b"disjoint_ok",
        intent.corroboration.as_bytes(),
        "pass",
        None,
        "strictly pairwise-disjoint cameras admitted as multi_sensor",
    )?;
    Ok(())
}

#[test]
fn rc_t02_storm_rate_limit_saturation_and_lost_ack_indeterminate_pin() -> TestResult {
    let test_name = "rc_t02_storm_and_lost_ack";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();
    let root = ContentDigest::sha256(b"t02-root-storm");

    // Rule with burst_capacity = 2, cooldown = 1s, refill = 60s -> 3rd event (spaced 2s apart)
    // passes cooldown and MUST hit token-bucket `RateLimited`.
    let mut engine = StandingAlertEngine::new(vec![build_rule(
        "rule:storm",
        AlertPolicyBasis::OperatorStandingSingleSensorRule,
        2,
        1_000_000_000,
    )?]);
    let ev1 = build_event_with_evidence(
        "evt:t02:storm:1",
        EventState::Witnessed,
        &[("power:a", EvidenceClass::Observed)],
    )?;
    let ev2 = build_event_with_evidence(
        "evt:t02:storm:2",
        EventState::Witnessed,
        &[("power:a", EvidenceClass::Observed)],
    )?;
    let ev3 = build_event_with_evidence(
        "evt:t02:storm:3",
        EventState::Witnessed,
        &[("power:a", EvidenceClass::Observed)],
    )?;

    let d1 = engine.evaluate_and_enqueue(&ev1, root, ev1.revision_digest(), 1_000_000_000);
    let d2 = engine.evaluate_and_enqueue(&ev2, root, ev2.revision_digest(), 3_000_000_000);
    let d3 = engine.evaluate_and_enqueue(&ev3, root, ev3.revision_digest(), 5_000_000_000);
    let [StandingAlertDecision::Dispatch(intent1)] = d1.as_slice() else {
        return Err(format!("expected d1 Dispatch, got {d1:?}").into());
    };
    if !matches!(d2.as_slice(), [StandingAlertDecision::Dispatch(_)]) {
        return Err(format!("expected d2 Dispatch, got {d2:?}").into());
    }
    if !matches!(
        d3.as_slice(),
        [StandingAlertDecision::Suppressed {
            reason: SuppressionReason::RateLimited,
            ..
        }]
    ) {
        return Err(format!("expected d3 RateLimited, got {d3:?}").into());
    }

    // Lost webhook ACK on intent1 -> record_indeterminate permanently pins it;
    // re-evaluating the exact same event MUST return AlreadyDispatched (NEVER resent under a new key!).
    engine.record_outcome(
        &intent1.rule_id,
        intent1.event_id.as_str(),
        intent1.event_revision,
        StandingDeliveryOutcome::Indeterminate,
        4_000,
    );
    if !engine.is_indeterminate(
        &intent1.rule_id,
        intent1.event_id.as_str(),
        intent1.event_revision,
    ) {
        return Err("intent1 must be permanently recorded as Indeterminate".into());
    }
    // Refill tokens by advancing clock beyond refill_period_ns (60s).
    let replay = engine.evaluate_and_enqueue(&ev1, root, ev1.revision_digest(), 120_000_000_000);
    if !matches!(
        replay.as_slice(),
        [StandingAlertDecision::Suppressed {
            reason: SuppressionReason::AlreadyDispatched,
            ..
        }]
    ) {
        return Err(format!("Indeterminate event must never redispatch, got {replay:?}").into());
    }

    logger.emit(
        test_name,
        "rate_limit_and_indeterminate_pin",
        "corr:t02:storm:1",
        "effect",
        606,
        started.elapsed().as_millis() as u64,
        0,
        intent1.idempotency_key.as_bytes(),
        b"indeterminate_pinned",
        "pass",
        None,
        "burst=2 rate-limited 3rd event and lost ACK permanently pinned Indeterminate",
    )?;
    Ok(())
}
