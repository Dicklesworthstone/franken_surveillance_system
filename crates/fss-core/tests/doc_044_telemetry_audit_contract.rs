#![forbid(unsafe_code)]
//! Contract & adversarial verification suite for `DOC-044` (`fss-x4a.5.44`):
//! Privacy-safe tracing, append-only security audit, multidimensional health telemetry,
//! and bounded-cardinality registered metrics.

use std::collections::BTreeMap;
use std::time::Instant;

use fss_core::telemetry::{
    AccessTransform, AppendOnlyAuditLog, AuditActionKind, AuditAppendParams, AuditOutcome,
    AuditSinkState, BoundedMetricRegistry, CorrelationContext, HealthDimension,
    HealthDimensionReading, HealthStatus, MetricKind, MetricSchema, MetricValue,
    MultidimensionalHealthSnapshot, PrivacySafeTracer, ScrubMode, TelemetryError, TelemetryPlane,
    TelemetryPrivacyClass, TraceEventClass, sanitize_attribute, validate_privacy_safe_text,
};
use fss_core::{
    ContentDigest, KnowledgeState, ObligationId, OperationId, ProvenanceClass, RegionId,
    ResourcePressure, TimestampNs,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn sample_correlation() -> CorrelationContext {
    let mut ctx = CorrelationContext::new("trace:doc044:001", "span:root").unwrap();
    ctx.mission_id = Some("mission:night-watch".into());
    ctx.session_id = Some("session:agent-1".into());
    ctx.workspace_id = Some("workspace:primary".into());
    ctx.request_id = Some("req:42".into());
    ctx.region_id = Some(RegionId::new("region:camera-east").unwrap());
    ctx.subject_handle = Some(ContentDigest::sha256(b"subject:opaque-1"));
    ctx.source_session_id = Some("src-session:cam-east-01".into());
    ctx.evidence_batch_digest = Some(ContentDigest::sha256(b"batch:100"));
    ctx.plan_digest = Some(ContentDigest::sha256(b"plan:7"));
    ctx.effect_operation_id = Some(OperationId::parse("op:alert-01").unwrap());
    ctx.obligation_id = Some(ObligationId::parse("ob:alert-01").unwrap());
    ctx.proof_bundle_digest = Some(ContentDigest::sha256(b"proof:bundle-01"));
    ctx.validate().unwrap();
    ctx
}

#[test]
fn doc_044_plane_separation_and_privacy_scrubbing_before_emission() {
    let start = Instant::now();
    // 1. Telemetry planes can NEVER upgrade evidence claims or grant authority.
    for plane in [
        TelemetryPlane::OperationalTrace,
        TelemetryPlane::SecurityAudit,
        TelemetryPlane::HealthTelemetry,
        TelemetryPlane::BoundedMetric,
    ] {
        assert!(!plane.can_upgrade_evidence_claim());
        assert!(!plane.grants_authority());
    }
    let corr = sample_correlation();
    assert!(!corr.grants_authority());
    let child = corr.child_span("span:child-1").unwrap();
    assert_eq!(child.parent_span_id.as_deref(), Some("span:root"));
    assert!(!child.grants_authority());

    // 2. Every prohibited secret/media/prompt class is blocked fail-closed and NEVER echoed!
    let hostile_payloads = [
        "Authorization: Bearer super_secret_token_999",
        "key=sk-live-secret-abcdef123456",
        "rtsp://admin:hunter2@192.168.1.50/stream1",
        "-----BEGIN PRIVATE KEY-----\nMIIE...",
        "data:image/jpeg;base64,/9j/4AAQSkZJRg==",
        "raw_prompt: tell me the homeowner schedule",
        "password=my-secret-pass",
    ];
    for raw in hostile_payloads {
        let err = validate_privacy_safe_text("detail", raw, 256).unwrap_err();
        assert!(matches!(err, TelemetryError::ProhibitedContentLeak { .. }));
        // Error display MUST NOT leak the secret payload!
        let msg = err.to_string();
        assert!(!msg.contains("hunter2"));
        assert!(!msg.contains("super_secret"));
        assert!(!msg.contains("sk-live"));
        assert!(!msg.contains("my-secret-pass"));

        // Under RedactToHandle mode, secret is replaced with an opaque handle + Redacted marker.
        let (safe, transform) = sanitize_attribute("attr", raw, ScrubMode::RedactToHandle).unwrap();
        assert_eq!(transform, AccessTransform::Redacted);
        assert!(safe.starts_with("[REDACTED:"));
        assert!(!safe.contains("hunter2"));
        assert!(!safe.contains("super_secret"));
    }

    emit_caplog(
        "doc_044_plane_separation_and_privacy_scrubbing",
        start.elapsed().as_millis(),
        &format!(
            "{{\"requirement\":\"DOC-044\",\"prohibited_patterns_blocked\":{},\"leak_echo_prevented\":true}}",
            hostile_payloads.len()
        ),
    );
}

#[test]
fn doc_044_non_droppable_sampling_and_bounded_trace_ring() {
    let start = Instant::now();
    // Even with 0% routine sampling (`routine_sample_ppm = 0`), ALL security/terminal/coverage
    // transitions MUST be retained 100%!
    let mut tracer = PrivacySafeTracer::new(0, 8, ScrubMode::RedactToHandle).unwrap();
    let corr = sample_correlation();

    // Routine spans are sampled out cleanly at 0 ppm.
    for i in 0..20 {
        let kept = tracer
            .emit(
                TimestampNs(100 + i),
                "EVT-TRACE-ROUTINE-001",
                TraceEventClass::RoutineSpan,
                TelemetryPrivacyClass::PublicOperational,
                corr.child_span(format!("span:routine-{i}")).unwrap(),
                "routine decode step",
            )
            .unwrap();
        assert!(!kept);
    }
    assert_eq!(tracer.sampled_out_routine_count(), 20);
    assert!(tracer.sampleable_events().is_empty());

    // All 6 non-droppable classes are retained 100%, with secrets redacted before retention.
    let critical_classes = [
        TraceEventClass::SecurityDecision,
        TraceEventClass::TerminalTransition,
        TraceEventClass::CoverageTransition,
        TraceEventClass::AuthorityDenial,
        TraceEventClass::AuditFailure,
        TraceEventClass::IndeterminateEffect,
    ];
    for (idx, class) in critical_classes.iter().enumerate() {
        let kept = tracer
            .emit(
                TimestampNs(200 + idx as i128),
                "EVT-TRACE-CRITICAL-001",
                *class,
                TelemetryPrivacyClass::ProtectedMetadata,
                corr.clone(),
                "rtsp://admin:hunter2@10.0.0.5/live failed auth",
            )
            .unwrap();
        assert!(kept);
    }
    assert_eq!(tracer.non_droppable_events().len(), 6);
    for ev in tracer.non_droppable_events() {
        assert_eq!(ev.access_transform, AccessTransform::Redacted);
        assert!(!ev.message.contains("hunter2"));
    }

    // Fill remaining 2 non-droppable slots, then verify hard ceiling fails closed rather than
    // silently dropping a security/terminal/coverage event!
    for idx in 0..2 {
        tracer
            .emit(
                TimestampNs(300 + idx),
                "EVT-TRACE-COVERAGE-002",
                TraceEventClass::CoverageTransition,
                TelemetryPrivacyClass::PublicOperational,
                corr.clone(),
                "camera east entered gap",
            )
            .unwrap();
    }
    assert_eq!(
        tracer.emit(
            TimestampNs(305),
            "EVT-TRACE-COVERAGE-003",
            TraceEventClass::CoverageTransition,
            TelemetryPrivacyClass::PublicOperational,
            corr,
            "overflow critical transition",
        ),
        Err(TelemetryError::NonDroppableRingFull { limit: 8 })
    );

    emit_caplog(
        "doc_044_non_droppable_sampling_and_ring",
        start.elapsed().as_millis(),
        "{\"requirement\":\"DOC-044\",\"routine_sampled_out\":20,\"non_droppable_retained\":8,\"hard_ceiling_refused\":true}",
    );
}

#[test]
fn doc_044_append_only_audit_hash_chain_fail_closed_and_privacy_projection() {
    let start = Instant::now();
    let mut log = AppendOnlyAuditLog::new(16).unwrap();
    let corr = sample_correlation();

    // 1. Append key accountability events (authority, secret-access metadata, model activation, denial).
    let r1 = log
        .append_consequential(AuditAppendParams {
            recorded_at: TimestampNs(1_000),
            correlation: corr.clone(),
            principal: "operator:owner".into(),
            capability: "CAP-MODEL-ACTIVATE-001".into(),
            action: AuditActionKind::ModelGenerationActivation,
            outcome: AuditOutcome::Allowed,
            target_digest: ContentDigest::sha256(b"model:v2"),
            privacy_class: TelemetryPrivacyClass::InternalDiagnostic,
            detail: "activated qualified model generation v2".into(),
        })
        .unwrap();
    assert_eq!(r1.sequence, 1);
    assert_eq!(r1.prev_digest, AppendOnlyAuditLog::genesis_digest());
    assert_eq!(r1.access_transform, AccessTransform::Clear);

    let r2 = log
        .append_consequential(AuditAppendParams {
            recorded_at: TimestampNs(2_000),
            correlation: corr.clone(),
            principal: "service:adapter-rtsp".into(),
            capability: "CAP-SECRET-HANDLE-001".into(),
            action: AuditActionKind::SecretAccessMetadata,
            outcome: AuditOutcome::Allowed,
            target_digest: ContentDigest::sha256(b"secret:key-slot-east"),
            privacy_class: TelemetryPrivacyClass::RestrictedAudit,
            detail: "resolved key-slot metadata handle".into(),
        })
        .unwrap();
    assert_eq!(r2.sequence, 2);
    assert_eq!(r2.prev_digest, r1.record_digest);
    assert_eq!(r2.access_transform, AccessTransform::HandleOnly);

    // 2. Secret leakage in audit detail fails closed before write!
    assert!(matches!(
        log.append_consequential(AuditAppendParams {
            recorded_at: TimestampNs(2_500),
            correlation: corr.clone(),
            principal: "service:adapter".into(),
            capability: "CAP-SECRET-HANDLE-001".into(),
            action: AuditActionKind::SecretAccessMetadata,
            outcome: AuditOutcome::Denied,
            target_digest: ContentDigest::sha256(b"secret:bad"),
            privacy_class: TelemetryPrivacyClass::RestrictedAudit,
            detail: "Bearer raw_leaked_token_12345".into(),
        }),
        Err(TelemetryError::ProhibitedContentLeak { .. })
    ));

    // 3. Clock regression fails closed!
    assert!(matches!(
        log.append_consequential(AuditAppendParams {
            recorded_at: TimestampNs(1_500),
            correlation: corr.clone(),
            principal: "operator:owner".into(),
            capability: "CAP-EVIDENCE-DELETE-001".into(),
            action: AuditActionKind::EvidenceDelete,
            outcome: AuditOutcome::Allowed,
            target_digest: ContentDigest::sha256(b"del:1"),
            privacy_class: TelemetryPrivacyClass::ProtectedMetadata,
            detail: "clock skew attempt".into(),
        }),
        Err(TelemetryError::ClockRegression { .. })
    ));

    // 4. Audit sink unavailability fails consequential operations CLOSED!
    log.set_sink_state(AuditSinkState::Unavailable {
        reason: "audit volume read-only".into(),
    });
    assert!(matches!(
        log.append_consequential(AuditAppendParams {
            recorded_at: TimestampNs(3_000),
            correlation: corr,
            principal: "operator:owner".into(),
            capability: "CAP-ACTUATE-ALERT-001".into(),
            action: AuditActionKind::ExternalEffect,
            outcome: AuditOutcome::Allowed,
            target_digest: ContentDigest::sha256(b"alert:1"),
            privacy_class: TelemetryPrivacyClass::ProtectedMetadata,
            detail: "consequential alert must block when audit unavailable".into(),
        }),
        Err(TelemetryError::AuditWriteFailedFailClosed { .. })
    ));
    log.set_sink_state(AuditSinkState::Healthy);

    // 5. Chain verification detects tampering; privacy projection withholds restricted entries!
    assert_eq!(
        AppendOnlyAuditLog::verify_chain(log.records()).unwrap(),
        log.head_digest()
    );
    let mut tampered = log.records().to_vec();
    tampered[0].detail = "forged detail".into();
    assert!(matches!(
        AppendOnlyAuditLog::verify_chain(&tampered),
        Err(TelemetryError::AuditChainCorrupt { sequence: 1, .. })
    ));

    let projected = log.project_for_privacy(TelemetryPrivacyClass::InternalDiagnostic);
    assert_eq!(projected[0].access_transform, AccessTransform::Clear);
    assert_eq!(projected[1].access_transform, AccessTransform::Withheld);
    assert_eq!(projected[1].principal, "[WITHHELD]");
    assert!(projected[1].detail.contains("WITHHELD"));

    emit_caplog(
        "doc_044_append_only_audit_chain",
        start.elapsed().as_millis(),
        &format!(
            "{{\"requirement\":\"DOC-044\",\"records_verified\":2,\"tamper_detected\":true,\"fail_closed_sink\":true,\"head_digest\":\"{}\"}}",
            log.head_digest()
        ),
    );
}

#[test]
fn doc_044_multidimensional_health_and_bounded_cardinality_metrics() {
    let start = Instant::now();
    let corr = sample_correlation();

    // 1. Multidimensional health: reachable camera that is optically obstructed (security-useless)
    //    AND has stale calibration MUST NOT flatten into Healthy!
    let mut readings = Vec::new();
    for dim in HealthDimension::ALL {
        let (status, valid_until, reason) = match dim {
            HealthDimension::DeviceReachabilityAuth => {
                (HealthStatus::Healthy, TimestampNs(2_000), None)
            }
            HealthDimension::ImageUsefulnessObstruction => (
                HealthStatus::Impaired,
                TimestampNs(2_000),
                Some("lens obstructed: reachable but security-useless".into()),
            ),
            HealthDimension::CalibrationMaskValidity => (
                HealthStatus::Healthy,
                TimestampNs(500), // expired relative to eval_at=1_000 -> MUST report Stale!
                None,
            ),
            _ => (HealthStatus::Healthy, TimestampNs(2_000), None),
        };
        readings.push(HealthDimensionReading {
            dimension: dim,
            status,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Derived,
            pressure: ResourcePressure::Nominal,
            observed_at: TimestampNs(100),
            valid_until,
            evidence_handle: Some(ContentDigest::sha256(dim.stable_id().as_bytes())),
            degradation_reason: reason,
        });
    }
    let snap =
        MultidimensionalHealthSnapshot::evaluate_and_seal(TimestampNs(1_000), corr, readings)
            .unwrap();
    assert!(!snap.can_upgrade_evidence_claim());
    assert_eq!(snap.worst_status, HealthStatus::Impaired);
    assert_eq!(
        snap.dimensions[&HealthDimension::CalibrationMaskValidity].status,
        HealthStatus::Stale
    );
    assert_eq!(
        snap.dimensions[&HealthDimension::CalibrationMaskValidity].knowledge_state,
        KnowledgeState::Stale
    );
    assert_eq!(
        snap.non_healthy_dimensions,
        vec![
            HealthDimension::ImageUsefulnessObstruction,
            HealthDimension::CalibrationMaskValidity,
        ]
    );

    // 2. Bounded-cardinality metrics refuse high-cardinality keys & enforce series ceiling!
    let mut metrics = BoundedMetricRegistry::new();
    assert!(matches!(
        MetricSchema::new(
            "bad_camera_metric",
            MetricKind::Counter,
            vec!["camera_id".into()],
            16,
        ),
        Err(TelemetryError::HighCardinalityLabelRefused { .. })
    ));

    metrics
        .register(
            MetricSchema::new(
                "fss_ingest_packets_total",
                MetricKind::Counter,
                vec!["codec".into(), "outcome".into()],
                2,
            )
            .unwrap(),
        )
        .unwrap();
    metrics
        .register(
            MetricSchema::new(
                "fss_pipeline_latency_ms",
                MetricKind::Histogram,
                vec!["stage".into()],
                4,
            )
            .unwrap(),
        )
        .unwrap();

    let l1 = BTreeMap::from([
        ("codec".into(), "h264".into()),
        ("outcome".into(), "ok".into()),
    ]);
    let l2 = BTreeMap::from([
        ("codec".into(), "h265".into()),
        ("outcome".into(), "ok".into()),
    ]);
    let l3 = BTreeMap::from([
        ("codec".into(), "mjpeg".into()),
        ("outcome".into(), "ok".into()),
    ]);
    assert_eq!(
        metrics
            .inc_counter("fss_ingest_packets_total", l1.clone(), 5)
            .unwrap(),
        5
    );
    assert_eq!(
        metrics
            .inc_counter("fss_ingest_packets_total", l2, 3)
            .unwrap(),
        3
    );
    // 3rd distinct series exceeds max_series=2 -> fail closed!
    assert_eq!(
        metrics.inc_counter("fss_ingest_packets_total", l3, 1),
        Err(TelemetryError::MetricCardinalityExceeded {
            metric: "fss_ingest_packets_total".into(),
            limit: 2,
        })
    );
    // Unregistered label key refused fail closed!
    let bad_label = BTreeMap::from([("event_id".into(), "ev:999".into())]);
    assert!(matches!(
        metrics.inc_counter("fss_ingest_packets_total", bad_label, 1),
        Err(TelemetryError::HighCardinalityLabelRefused { .. })
    ));

    let hl = BTreeMap::from([("stage".into(), "detect".into())]);
    metrics
        .observe_histogram("fss_pipeline_latency_ms", hl.clone(), 12, &[10, 50, 100])
        .unwrap();
    metrics
        .observe_histogram("fss_pipeline_latency_ms", hl.clone(), 4, &[10, 50, 100])
        .unwrap();
    assert!(matches!(
        metrics.get("fss_pipeline_latency_ms", &hl),
        Some(MetricValue::Histogram {
            count: 2,
            sum: 16,
            ..
        })
    ));

    let m_snap = metrics.snapshot(TimestampNs(1_000));
    assert_eq!(m_snap.total_series, 3);

    emit_caplog(
        "doc_044_health_and_bounded_metrics",
        start.elapsed().as_millis(),
        &format!(
            "{{\"requirement\":\"DOC-044\",\"health_dimensions\":13,\"stale_enforced\":true,\"cardinality_enforced\":true,\"health_digest\":\"{}\",\"metric_digest\":\"{}\"}}",
            snap.snapshot_digest, m_snap.snapshot_digest
        ),
    );
}
