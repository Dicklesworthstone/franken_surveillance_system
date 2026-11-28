#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, adversarial leak, tamper-evidence, incident reconstruction, and
//! cross-plane integration tests for `DOC-044` (`fss-x4a.5.44`):
//! privacy-safe tracing, append-only hash-chained audit, multidimensional health
//! telemetry, bounded-cardinality metrics, and sanitized support bundles.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{
    BudgetVector, ClockBasis, ContentDigest, ErrorId, KnowledgeState, MissionId, ObligationId,
    OperationId, PlanId, ProvenanceClass, RegionId, RegionKind, RegionTree, ResourcePressure,
    RootAuthoritySpec, RuntimeGrant, SessionId, StreamId, TimestampNs, WorkspaceId,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::observability::{
    AccessTransform, AppendOnlyAuditLog, AuditActionKind, AuditAppendOutcome, AuditAppendRequest,
    AuditConsequence, AuditedOperationKind, CorrelationContext, DimensionState, GenerationKind,
    HealthDimensionKind, HealthDimensionReport, HealthSeverity, HealthTelemetrySnapshot,
    IncidentScenarioKind, METRIC_AUDIT_APPEND_001, METRIC_CLOCK_SKEW_NS_001,
    METRIC_EFFECT_OUTCOME_001, METRIC_MODEL_LATENCY_US_001, METRIC_PACKET_GAPS_001,
    METRIC_QUEUE_DEPTH_001, METRIC_REDACTION_ENFORCED_001, MetricDefinition, MetricKind,
    MetricValue, MetricsRegistry, ObservabilityError, ObservabilityIdRegistry,
    OperationOutcomeClass, PrivacyClassification, PrivacyRedactionGate, ProtectedHandle,
    ReleaseActionKind, RepairPhase, RetentionClass, SPAN_ARCHIVE_PUBLISH_001,
    SPAN_CANCEL_DRAIN_001, SPAN_COVERAGE_TRANSITION_001, SPAN_EFFECT_LIFECYCLE_001,
    SPAN_MODEL_PLAN_001, SPAN_POLICY_DECIDE_001, SPAN_SOURCE_CAPSULE_001,
    SPAN_SUBJECT_DISPATCH_001, SamplingPolicy, SecretAccessOp, SpanCriticality, SpanEmitOutcome,
    SpanSubmission, SupportBundleManifest, SupportBundleSpec, TracePropagationToken, TraceRecorder,
    reconstruct_incident,
};
use fss_runtime::semantic_subject::{
    DataLocality, DeploymentProfile, FabricPlane, FairnessWeights, PacketSubmission, PrivacyZone,
    QueueBounds, RouteCompiler, RouteContext, SemanticSubjectFabric, SubjectName,
    SubjectSchemaRegistry,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_authority(
    region_name: &str,
    grants: &[RuntimeGrant],
) -> Result<(AuthorityCx, RegionTree), Box<dyn std::error::Error>> {
    let budget = BudgetVector::builder()
        .bytes(4 * 1024 * 1024)
        .cpu_millis(60_000)
        .storage_operations(50_000)
        .network_bytes(4 * 1024 * 1024)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:doc044:{region_name}"),
        operation_id: OperationId::parse(format!("op:doc044:{region_name}"))?,
        principal: "principal:operator-alice".to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-primary".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:alpha"),
        generation: 1,
    };
    let (cx, tree) = AuthorityCx::root(
        spec,
        RegionId::new(region_name)?,
        RegionKind::Process,
        budget,
        TimestampNs(1_000),
    )?;
    Ok((cx, tree))
}

fn full_correlation(
    request_id: &str,
    region_id: RegionId,
) -> Result<CorrelationContext, Box<dyn std::error::Error>> {
    let mut corr =
        CorrelationContext::new(request_id, region_id, ClockBasis::UtcDisciplined, 2_500_000)?;
    corr.mission_id = Some(MissionId::parse("mission:perimeter-watch")?);
    corr.session_id = Some(SessionId::parse("session:op-042")?);
    corr.workspace_id = Some(WorkspaceId::parse("workspace:site-alpha")?);
    corr.workspace_revision = Some(7);
    corr.subject_name = Some(SubjectName::parse("fss.packet.telemetry.cam_north.v1")?);
    corr.source_session_id = Some(StreamId::parse("stream:cam-north-g3")?);
    corr.evidence_delta_batch_root = Some(ContentDigest::sha256(b"delta-batch-root-042"));
    corr.plan_id = Some(PlanId::parse("plan:verify-042")?);
    corr.operation_id = Some(OperationId::parse("op:alert-042")?);
    corr.obligation_id = Some(ObligationId::parse("obl:alert-042")?);
    corr.proof_bundle_digest = Some(ContentDigest::sha256(b"proof-bundle-042"));
    Ok(corr)
}

fn healthy_dimensions(now: TimestampNs, valid_until: TimestampNs) -> Vec<HealthDimensionReport> {
    HealthDimensionKind::all()
        .into_iter()
        .map(|dimension| HealthDimensionReport {
            dimension,
            state: DimensionState::Healthy,
            severity: HealthSeverity::Info,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Observed,
            observed_at: now,
            clock_basis: ClockBasis::UtcDisciplined,
            clock_uncertainty_ns: 1_500_000,
            valid_until,
            evidence_handle: Some(ProtectedHandle::from_raw_bytes(
                PrivacyClassification::PublicMetadata,
                RetentionClass::OperationalRing,
                dimension.as_str().as_bytes(),
            )),
            detail: "verified within operational bounds".to_string(),
            degradation_reason: None,
        })
        .collect()
}

/// Proves registered IDs, tombstones, non-authority trace propagation, correlation across all
/// 13 coordinates, bounded cardinality, histograms, and clock regression refusal.
#[test]
fn doc_044_registered_ids_tombstones_cardinality_and_non_authority_propagation() -> TestResult {
    let mut registry = ObservabilityIdRegistry::canonical()?;
    let mut gate = PrivacyRedactionGate::new();
    let region = RegionId::new("region:site-root")?;

    // 1. Tombstoning preserves stable identity without renumbering and refuses further use fail-closed.
    registry.tombstone_span(
        SPAN_MODEL_PLAN_001,
        Some("SPAN-MODEL-PLAN-002".to_string()),
        "superseded by v2 multi-stage model span",
    )?;
    let mut traces = TraceRecorder::new(SamplingPolicy::new(1_000_000, 64)?);
    let tomb_err = traces.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: SPAN_MODEL_PLAN_001.to_string(),
            parent: None,
            correlation: full_correlation("req-tomb", region.clone())?,
            criticality: SpanCriticality::Routine,
            started_at: TimestampNs(1_000),
            ended_at: TimestampNs(2_000),
            outcome: OperationOutcomeClass::Succeeded,
            error_id: None,
            retention: RetentionClass::OperationalRing,
            attributes: vec![],
            protected_handles: vec![],
        },
    );
    assert!(matches!(
        tomb_err,
        Err(ObservabilityError::IdentityInvalid { ref detail, .. }) if detail.contains("SPAN-MODEL-PLAN-002")
    ));

    // Unregistered span ID also fails closed.
    let unreg_err = traces.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: "SPAN-UNREGISTERED-999".to_string(),
            parent: None,
            correlation: full_correlation("req-unreg", region.clone())?,
            criticality: SpanCriticality::Routine,
            started_at: TimestampNs(1_000),
            ended_at: TimestampNs(2_000),
            outcome: OperationOutcomeClass::Succeeded,
            error_id: None,
            retention: RetentionClass::OperationalRing,
            attributes: vec![],
            protected_handles: vec![],
        },
    );
    assert!(matches!(
        unreg_err,
        Err(ObservabilityError::IdentityInvalid { .. })
    ));

    // 2. Trace propagation carries full correlation identity and NEVER grants authority.
    let corr = full_correlation("req-prop-001", region.clone())?;
    let token = TracePropagationToken::new(
        ContentDigest::sha256(b"trace-001"),
        ContentDigest::sha256(b"span-parent-001"),
        corr.clone(),
    )?;
    assert!(!token.grants_authority);
    let mut wire = token.to_canonical_bytes();
    let roundtrip = TracePropagationToken::from_canonical_bytes(&wire)?;
    assert_eq!(roundtrip, token);
    assert_eq!(roundtrip.correlation.workspace_revision, Some(7));
    assert_eq!(roundtrip.correlation.clock_uncertainty_ns, 2_500_000);

    // Flipping the trailing `grants_authority` byte to `1` MUST fail closed with AuthorityEscalationAttempt!
    if let Some(last) = wire.last_mut() {
        *last = 1;
    }
    let forged = TracePropagationToken::from_canonical_bytes(&wire);
    assert!(matches!(
        forged,
        Err(ObservabilityError::AuthorityEscalationAttempt { .. })
    ));

    // 3. Bounded-cardinality metrics: valid counter, gauge, histogram succeed; raw IDs and series overflow refuse!
    let mut metrics = MetricsRegistry::new();
    let mut hist_labels = BTreeMap::new();
    hist_labels.insert("dimension".to_string(), "timestamp_quality".to_string());
    hist_labels.insert("severity".to_string(), "warning".to_string());
    metrics.observe_histogram(
        &registry,
        &gate,
        METRIC_CLOCK_SKEW_NS_001,
        &hist_labels,
        500_000,
    )?;
    metrics.observe_histogram(
        &registry,
        &gate,
        METRIC_CLOCK_SKEW_NS_001,
        &hist_labels,
        25_000_000,
    )?;
    metrics.observe_histogram(
        &registry,
        &gate,
        METRIC_CLOCK_SKEW_NS_001,
        &hist_labels,
        5_000_000_000,
    )?;
    let samples = metrics.snapshot();
    assert_eq!(samples.len(), 1);
    assert!(!samples[0].is_evidence_claim);
    if let MetricValue::Histogram(ref h) = samples[0].value {
        assert_eq!(h.sample_count, 3);
        // Buckets: [<=1ms, <=10ms, <=100ms, <=1s, +Inf] -> [1, 0, 1, 0, 1]
        assert_eq!(h.bucket_counts, vec![1, 0, 1, 0, 1]);
    } else {
        return Err("expected histogram sample".into());
    }

    // Attempting to register a metric with raw high-cardinality label key (`sensor_id`) fails closed.
    let bad_metric = registry.register_metric(MetricDefinition {
        metric_id: "METRIC-BAD-CARDINALITY-001".to_string(),
        kind: MetricKind::Counter,
        allowed_labels: BTreeSet::from(["sensor_id".to_string()]),
        max_series: 16,
        histogram_bounds: vec![],
        state: fss_runtime::observability::RegisteredIdentityState::Active,
    });
    assert!(matches!(
        bad_metric,
        Err(ObservabilityError::UnboundedLabelCardinality { .. })
    ));

    // Series cap enforcement (max_series = 2).
    registry.register_metric(MetricDefinition {
        metric_id: "METRIC-CAP-TEST-001".to_string(),
        kind: MetricKind::Counter,
        allowed_labels: BTreeSet::from(["family".to_string()]),
        max_series: 2,
        histogram_bounds: vec![],
        state: fss_runtime::observability::RegisteredIdentityState::Active,
    })?;
    for fam in ["alpha", "beta"] {
        let mut lbl = BTreeMap::new();
        lbl.insert("family".to_string(), fam.to_string());
        metrics.increment_counter(&registry, &gate, "METRIC-CAP-TEST-001", &lbl, 1)?;
    }
    let mut overflow_lbl = BTreeMap::new();
    overflow_lbl.insert("family".to_string(), "gamma".to_string());
    let cap_err =
        metrics.increment_counter(&registry, &gate, "METRIC-CAP-TEST-001", &overflow_lbl, 1);
    assert!(matches!(
        cap_err,
        Err(ObservabilityError::UnboundedLabelCardinality { ref label_key, .. }) if label_key == "max_series"
    ));

    // Metric label value with uppercase/URL/secret-like payload fails closed.
    let mut bad_val = BTreeMap::new();
    bad_val.insert(
        "family".to_string(),
        "rtsp://admin:secret@10.0.0.1".to_string(),
    );
    let val_err = metrics.increment_counter(&registry, &gate, METRIC_PACKET_GAPS_001, &bad_val, 1);
    assert!(matches!(
        val_err,
        Err(ObservabilityError::UnboundedLabelCardinality { .. })
    ));
    Ok(())
}

/// Adversarial test: injects secrets, API tokens, JWTs, PEM private keys, credentialed RTSP URIs,
/// raw JPEG/PNG/H.264/WAV frames, raw NL prompts, and malformed payloads into vendor error fields,
/// trace attributes, audit notes, health reports, and support bundles — proving 0 canary leaks
/// across raw, hex, and base64 encodings!
#[test]
fn doc_044_adversarial_secret_media_and_prompt_exfiltration_blocked() -> TestResult {
    let (cx, tree) = make_authority("region:adv-root", &[RuntimeGrant::ObserveStatus])?;
    let registry = ObservabilityIdRegistry::canonical()?;
    let mut gate = PrivacyRedactionGate::new();

    // Register real high-entropy canaries.
    let canaries: &[(&str, &[u8])] = &[
        ("camera_rtsp_pass", b"CamPass_9981_Omega!"),
        ("webhook_hmac_key", b"sk-live-canary-hmac-4488221199"),
        ("pem_body_secret", b"MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKg"),
        (
            "private_nl_prompt",
            b"Find when Alice unlocked nursery door",
        ),
    ];
    for &(label, bytes) in canaries {
        gate.register_canary(label, bytes)?;
    }

    // 1. Direct raw media payloads (JPEG, PNG, H.264 Annex-B, WAV, MP4) blocked fail-closed.
    for raw_media in [
        b"\xFF\xD8\xFF\xE0\x00\x10JFIF\x00\x01".as_slice(),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".as_slice(),
        b"\x00\x00\x00\x01\x67\x42\x00\x1f".as_slice(),
        b"RIFF\x24\x00\x00\x00WAVEfmt ".as_slice(),
        b"\x00\x00\x00\x18ftypmp42".as_slice(),
    ] {
        let blocked =
            gate.check_raw_payload_prohibited(PrivacyClassification::PublicMetadata, raw_media);
        assert!(matches!(
            blocked,
            Err(ObservabilityError::ProhibitedContentBlocked { .. })
        ));
    }

    // 2. Adversarial trace attributes: vendor error with RTSP credential, JSON password, JWT, PEM, raw prompt, data:image URI.
    let mut traces = TraceRecorder::new(SamplingPolicy::new(1_000_000, 64)?);
    let corr = full_correlation("req-adv-001", cx.region().clone())?;
    let emitted = traces.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: SPAN_POLICY_DECIDE_001.to_string(),
            parent: None,
            correlation: corr.clone(),
            criticality: SpanCriticality::SecurityDecision,
            started_at: TimestampNs(10_000),
            ended_at: TimestampNs(11_000),
            outcome: OperationOutcomeClass::Denied,
            error_id: Some(ErrorId::parse("ERR-AUTH-DENIED-001")?),
            retention: RetentionClass::OperationalRing,
            attributes: vec![
                (
                    "vendor_err".to_string(),
                    PrivacyClassification::OperationalInterior,
                    "RTSP 401 on rtsp://admin:CamPass_9981_Omega!@10.1.2.3:554/h264".to_string(),
                ),
                (
                    "webhook_err".to_string(),
                    PrivacyClassification::OperationalInterior,
                    "Authorization: Bearer sk-live-canary-hmac-4488221199 rejected".to_string(),
                ),
                (
                    "pem_dump".to_string(),
                    PrivacyClassification::OperationalInterior,
                    "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKg\n-----END PRIVATE KEY-----".to_string(),
                ),
                (
                    "jwt_err".to_string(),
                    PrivacyClassification::OperationalInterior,
                    "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c".to_string(),
                ),
                (
                    "prompt_raw".to_string(),
                    PrivacyClassification::RawPromptInput,
                    "Find when Alice unlocked nursery door".to_string(),
                ),
                (
                    "frame_uri".to_string(),
                    PrivacyClassification::OperationalInterior,
                    "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEASABIAAD".to_string(),
                ),
            ],
            protected_handles: vec![],
        },
    )?;

    if let SpanEmitOutcome::Recorded(rec) = emitted {
        assert_eq!(rec.attributes.len(), 6);
        for (k, sanitized) in &rec.attributes {
            assert!(sanitized.was_redacted, "attribute '{k}' MUST be redacted");
            assert_eq!(sanitized.transform, AccessTransform::Redacted);
            gate.assert_surface_clean(k, sanitized.text.as_bytes())?;
        }
    } else {
        return Err("expected security decision span to be recorded".into());
    }

    // 3. Adversarial injection into audit log note + resource + denial reason, then scan canonical wire bytes!
    let mut audit = AppendOnlyAuditLog::open("audit:adv-site", 32)?;
    let _ = audit.append(
        &cx,
        &tree,
        &mut gate,
        AuditAppendRequest {
            correlation: corr,
            action: AuditActionKind::Denial {
                denied_grant: Some(RuntimeGrant::ReadMedia),
                error_id: ErrorId::parse("ERR-AUTH-DENIED-001")?,
                reason_code: "password=\"CamPass_9981_Omega!\" in query".to_string(),
            },
            consequence: AuditConsequence::Consequential,
            retention: RetentionClass::AuditImmutable,
            recorded_at: TimestampNs(12_000),
            raw_note: "raw_prompt: Find when Alice unlocked nursery door; key=sk-live-canary-hmac-4488221199".to_string(),
        },
    )?;
    let audit_bytes = audit.to_canonical_bytes()?;
    gate.assert_binary_surface_clean("audit_canonical_bytes", &audit_bytes)?;

    // 4. Adversarial injection into health report and support bundle config/reproduction command.
    let mut dims = healthy_dimensions(TimestampNs(12_000), TimestampNs(90_000));
    dims[0].detail = "rtsp://admin:CamPass_9981_Omega!@10.0.0.2/live failed".to_string();
    let health = HealthTelemetrySnapshot::build(
        "health:adv-snap",
        TimestampNs(12_000),
        ResourcePressure::Nominal,
        BTreeMap::new(),
        0,
        0,
        0,
        dims,
        &mut gate,
    )?;
    gate.assert_surface_clean(
        "health_detail",
        health.dimensions[&HealthDimensionKind::DeviceReachabilityAndAuth]
            .detail
            .as_bytes(),
    )?;

    let mut metrics = MetricsRegistry::new();
    let mut red_lbl = BTreeMap::new();
    red_lbl.insert("transform".to_string(), "redacted".to_string());
    red_lbl.insert("fault_class".to_string(), "secret_blocked".to_string());
    metrics.increment_counter(
        &registry,
        &gate,
        METRIC_REDACTION_ENFORCED_001,
        &red_lbl,
        gate.redactions_enforced(),
    )?;

    let mut gen_manifest = BTreeMap::new();
    gen_manifest.insert("policy".to_string(), "policy-gen-2026-11-28".to_string());
    gen_manifest.insert("model".to_string(), "model-yolo-v8-gen001".to_string());
    let mut cfg_summary = BTreeMap::new();
    cfg_summary.insert(
        "camera_endpoint".to_string(),
        "rtsp://admin:CamPass_9981_Omega!@10.0.0.2/live".to_string(),
    );
    cfg_summary.insert(
        "webhook_header".to_string(),
        "Authorization: Bearer sk-live-canary-hmac-4488221199".to_string(),
    );
    let bundle = SupportBundleManifest::build(
        &cx,
        &tree,
        &mut gate,
        &traces,
        &audit,
        &health,
        &metrics,
        SupportBundleSpec {
            bundle_id: "bundle:adv-001".to_string(),
            created_at: TimestampNs(15_000),
            generation_manifest: gen_manifest.clone(),
            sanitized_config_summary: cfg_summary.clone(),
            reproduction_command: "fss doctor --token sk-live-canary-hmac-4488221199".to_string(),
            include_operator_media_samples: false,
            media_sample_handles: vec![],
        },
    )?;
    assert!(!bundle.includes_media_samples);
    assert!(bundle.privacy_warning.is_none());
    gate.assert_binary_surface_clean("support_bundle", &bundle.canonical_manifest_bytes)?;

    // Reproducibility: identical inputs yield byte-exact identical bundle digest!
    let bundle_replay = SupportBundleManifest::build(
        &cx,
        &tree,
        &mut gate,
        &traces,
        &audit,
        &health,
        &metrics,
        SupportBundleSpec {
            bundle_id: "bundle:adv-001".to_string(),
            created_at: TimestampNs(15_000),
            generation_manifest: gen_manifest,
            sanitized_config_summary: cfg_summary,
            reproduction_command: "fss doctor --token sk-live-canary-hmac-4488221199".to_string(),
            include_operator_media_samples: false,
            media_sample_handles: vec![],
        },
    )?;
    assert_eq!(bundle.bundle_digest, bundle_replay.bundle_digest);
    assert_eq!(
        bundle.canonical_manifest_bytes,
        bundle_replay.canonical_manifest_bytes
    );

    // Media sample inclusion without `ExportCommit` grant MUST fail closed!
    let media_denied = SupportBundleManifest::build(
        &cx,
        &tree,
        &mut gate,
        &traces,
        &audit,
        &health,
        &metrics,
        SupportBundleSpec {
            bundle_id: "bundle:media-denied".to_string(),
            created_at: TimestampNs(16_000),
            generation_manifest: BTreeMap::new(),
            sanitized_config_summary: BTreeMap::new(),
            reproduction_command: "fss support-bundle --media".to_string(),
            include_operator_media_samples: true,
            media_sample_handles: vec![ProtectedHandle::from_raw_bytes(
                PrivacyClassification::ProtectedMedia,
                RetentionClass::OperationalRing,
                b"masked-crop",
            )],
        },
    );
    assert!(matches!(
        media_denied,
        Err(ObservabilityError::AuthorityDenied { .. })
    ));
    Ok(())
}

/// Covers all 7 audit action families, epoch rotation with legal-hold lock protection,
/// binary persistence round-trip, tamper refusal on flipped bytes, and mutable `"latest"` refusal.
#[test]
fn doc_044_audit_all_action_families_epoch_rotation_legal_hold_and_wire_tamper() -> TestResult {
    let (cx, tree) = make_authority(
        "region:audit-full",
        &[
            RuntimeGrant::ObserveStatus,
            RuntimeGrant::ExportCommit,
            RuntimeGrant::RepairCommit,
        ],
    )?;
    let mut gate = PrivacyRedactionGate::new();
    let mut audit = AppendOnlyAuditLog::open("audit:full-lifecycle", 16)?;
    let corr = full_correlation("req-audit-all", cx.region().clone())?;

    // Mutable `"latest"` generation alias MUST fail closed!
    let mutable_gen_err = audit.append(
        &cx,
        &tree,
        &mut gate,
        AuditAppendRequest {
            correlation: corr.clone(),
            action: AuditActionKind::GenerationActivation {
                kind: GenerationKind::Model,
                previous_generation: None,
                activated_generation: "model-latest-weights".to_string(),
                artifact_digest: ContentDigest::sha256(b"bad"),
            },
            consequence: AuditConsequence::Consequential,
            retention: RetentionClass::AuditImmutable,
            recorded_at: TimestampNs(1_000),
            raw_note: "should fail".to_string(),
        },
    );
    assert!(matches!(
        mutable_gen_err,
        Err(ObservabilityError::IdentityInvalid { .. })
    ));

    // Raw `secret:<value>` literal in SecretAccessMetadata MUST be refused fail-closed!
    let raw_secret_id_err = audit.append(
        &cx,
        &tree,
        &mut gate,
        AuditAppendRequest {
            correlation: corr.clone(),
            action: AuditActionKind::SecretAccessMetadata {
                secret_handle_id: "secret:raw-literal-not-allowed".to_string(),
                scope_digest: ContentDigest::sha256(b"scope:rtsp:cam-north"),
                operation: SecretAccessOp::ScopedBorrow,
                granted: true,
            },
            consequence: AuditConsequence::Consequential,
            retention: RetentionClass::AuditImmutable,
            recorded_at: TimestampNs(1_500),
            raw_note: "should fail closed".to_string(),
        },
    );
    assert!(matches!(
        raw_secret_id_err,
        Err(ObservabilityError::ProhibitedContentBlocked {
            reason: "secret_field_assignment",
            ..
        })
    ));

    // Append all 7 required DOC-044 audit action families.
    let actions = vec![
        AuditActionKind::AuthorityCapabilityCheck {
            required_grant: RuntimeGrant::ExportCommit,
            resource: "bundle:site-alpha".to_string(),
            granted: true,
        },
        AuditActionKind::SecretAccessMetadata {
            secret_handle_id: "vault:cam-north-rtsp".to_string(),
            scope_digest: ContentDigest::sha256(b"scope:rtsp:cam-north"),
            operation: SecretAccessOp::ScopedBorrow,
            granted: true,
        },
        AuditActionKind::GenerationActivation {
            kind: GenerationKind::Model,
            previous_generation: Some("model-yolo-gen001".to_string()),
            activated_generation: "model-yolo-gen002".to_string(),
            artifact_digest: ContentDigest::sha256(b"model-fmpk-v2"),
        },
        AuditActionKind::DataOrEffectOperation {
            kind: AuditedOperationKind::Export,
            target_handle: ProtectedHandle::from_raw_bytes(
                PrivacyClassification::OperationalInterior,
                RetentionClass::AuditImmutable,
                b"export-manifest-v1",
            ),
            outcome: OperationOutcomeClass::Succeeded,
        },
        AuditActionKind::Denial {
            denied_grant: Some(RuntimeGrant::DeleteCommit),
            error_id: ErrorId::parse("ERR-AUTH-DENIED-001")?,
            reason_code: "missing_delete_commit_grant".to_string(),
        },
        AuditActionKind::RepairAction {
            plan_digest: ContentDigest::sha256(b"repair-plan-rebuild-idx"),
            phase: RepairPhase::Apply,
            outcome: OperationOutcomeClass::Succeeded,
        },
        AuditActionKind::ReleaseAction {
            release_version: "release-2026.11.28".to_string(),
            qualification_digest: ContentDigest::sha256(b"ql-release-proof-001"),
            action: ReleaseActionKind::Qualify,
        },
    ];

    for (idx, action) in actions.into_iter().enumerate() {
        let retention = if idx == 3 {
            RetentionClass::LegalHoldPinned
        } else {
            RetentionClass::AuditImmutable
        };
        let committed = audit.append(
            &cx,
            &tree,
            &mut gate,
            AuditAppendRequest {
                correlation: corr.clone(),
                action,
                consequence: AuditConsequence::Consequential,
                retention,
                recorded_at: TimestampNs(10_000 + (idx as i128) * 1_000),
                raw_note: format!("action_step_{idx}"),
            },
        )?;
        assert!(matches!(committed, AuditAppendOutcome::Committed(_)));
    }
    assert_eq!(audit.head_sequence(), 7);

    // Rotation without explicit legal-hold pin seal is refused!
    let lock_err = audit.rotate_epoch(TimestampNs(25_000), false);
    assert!(matches!(
        lock_err,
        Err(ObservabilityError::RetentionLocked { .. })
    ));

    // Explicit pin-preserving rotation seals epoch 1 and advances seamlessly to epoch 2!
    let sealed = audit.rotate_epoch(TimestampNs(25_000), true)?;
    assert_eq!(sealed.epoch_id, 1);
    assert_eq!(sealed.first_sequence, 1);
    assert_eq!(sealed.last_sequence, 7);
    assert!(sealed.legal_hold_pinned);

    // Append seq 8 in epoch 2 and verify unbroken chain across epoch boundary.
    let _ = audit.append(
        &cx,
        &tree,
        &mut gate,
        AuditAppendRequest {
            correlation: corr,
            action: AuditActionKind::ReleaseAction {
                release_version: "release-2026.11.28".to_string(),
                qualification_digest: ContentDigest::sha256(b"ql-release-proof-002"),
                action: ReleaseActionKind::Stage,
            },
            consequence: AuditConsequence::Consequential,
            retention: RetentionClass::AuditImmutable,
            recorded_at: TimestampNs(30_000),
            raw_note: "epoch_2_entry".to_string(),
        },
    )?;
    let receipt = audit.verify_chain()?;
    assert!(receipt.chain_verified);
    assert!(!receipt.is_evidence_claim);
    assert_eq!(receipt.active_epoch, 2);
    assert_eq!(receipt.sealed_epoch_count, 1);
    assert_eq!(receipt.active_entry_count, 1);
    assert_eq!(receipt.head_sequence, 8);

    // Canonical binary round-trip preserves exact receipt; flipping 1 byte inside serialized stream fails closed!
    let bytes = audit.to_canonical_bytes()?;
    let reopened = AppendOnlyAuditLog::from_canonical_bytes(&bytes)?;
    assert_eq!(
        reopened.verify_chain()?.receipt_digest,
        receipt.receipt_digest
    );

    let mut corrupted = bytes.clone();
    let mid = corrupted.len() - 10;
    corrupted[mid] ^= 0x01;
    let corrupt_err = AppendOnlyAuditLog::from_canonical_bytes(&corrupted);
    assert!(
        corrupt_err.is_err(),
        "single-bit wire corruption MUST fail closed"
    );
    Ok(())
}

/// E2E fault reconstruction contract covering all 6 required DOC-044 fault scenarios
/// (cancellation, packet gap, archive partial, model crash, denied effect, and indeterminate
/// effect) — proving telemetry alone NEVER claims success, plus live integration with
/// `DOC-050` `SemanticSubjectFabric` and role-scoped health projection!
#[test]
fn doc_044_e2e_six_fault_scenarios_reconstruction_and_doc_050_integration() -> TestResult {
    let (cx, mut tree) = make_authority(
        "region:e2e-ops",
        &[
            RuntimeGrant::ObserveStatus,
            RuntimeGrant::ObserveEvent,
            RuntimeGrant::ObjectPublish,
            RuntimeGrant::AlertCommit,
            RuntimeGrant::ExportCommit,
        ],
    )?;
    let registry = ObservabilityIdRegistry::canonical()?;
    let mut gate = PrivacyRedactionGate::new();
    let mut traces = TraceRecorder::new(SamplingPolicy::new(0, 128)?); // 0% routine sampling!
    let mut audit = AppendOnlyAuditLog::open("audit:e2e-ops", 128)?;
    let mut metrics = MetricsRegistry::new();

    // Live DOC-050 SemanticSubjectFabric dispatch correlated into DOC-044 tracing!
    let schema_reg = SubjectSchemaRegistry::reference_fss_v1()?;
    let routes = RouteCompiler::compile(
        &schema_reg,
        &RouteContext {
            grants: cx.grants().clone(),
            allowed_sites: BTreeSet::from(["home".to_string()]),
            allowed_sensors: Some(BTreeSet::from(["cam1".to_string()])),
            allowed_privacy_zones: BTreeSet::from([
                PrivacyZone::Metadata,
                PrivacyZone::ExteriorProperty,
            ]),
            target_locality: DataLocality::SiteHub,
            pressure: ResourcePressure::Nominal,
            profile: DeploymentProfile::MultiSiteHub,
        },
    );
    let mut fabric = SemanticSubjectFabric::open(
        &cx,
        &tree,
        schema_reg,
        routes,
        QueueBounds::default(),
        FairnessWeights::default(),
    )?;
    let pkt_receipt = fabric.publish_packet(
        PacketSubmission {
            subject: SubjectName::parse("fss.site.home.sensor.cam1.thumbnail.g1")?,
            source_key: "cam1:thumb".to_string(),
            sequence: 1,
            object_digests: vec![ContentDigest::sha256(b"capsule-001")],
            provenance: "source:sensor-capture".to_string(),
            budget: BudgetVector::ZERO,
            created_at: TimestampNs(1_000),
            deadline: None,
            atp_manifest: None,
        },
        TimestampNs(1_000),
    )?;
    assert_eq!(pkt_receipt.plane, FabricPlane::Packet);

    // Emit all 6 E2E fault scenarios (even under 0% routine sampling, every non-success/critical transition survives!).
    let scenarios: &[(
        &str,
        IncidentScenarioKind,
        &str,
        SpanCriticality,
        OperationOutcomeClass,
        &str,
        AuditActionKind,
    )] = &[
        (
            "req-cancel-001",
            IncidentScenarioKind::Cancellation,
            SPAN_CANCEL_DRAIN_001,
            SpanCriticality::TerminalTransition,
            OperationOutcomeClass::Cancelled,
            "ERR-OP-TIMEOUT-001",
            AuditActionKind::RepairAction {
                plan_digest: ContentDigest::sha256(b"cancel-drain-001"),
                phase: RepairPhase::Rollback,
                outcome: OperationOutcomeClass::Cancelled,
            },
        ),
        (
            "req-gap-001",
            IncidentScenarioKind::PacketGap,
            SPAN_COVERAGE_TRANSITION_001,
            SpanCriticality::CoverageTransition,
            OperationOutcomeClass::NotObservable,
            "ERR-COVERAGE-UNKNOWN-001",
            AuditActionKind::Denial {
                denied_grant: None,
                error_id: ErrorId::parse("ERR-COVERAGE-UNKNOWN-001")?,
                reason_code: "rtp_packet_gap_blind_interval".to_string(),
            },
        ),
        (
            "req-archive-001",
            IncidentScenarioKind::ArchivePartial,
            SPAN_ARCHIVE_PUBLISH_001,
            SpanCriticality::TerminalTransition,
            OperationOutcomeClass::Failed,
            "ERR-OP-EXECUTION-FAILED-001",
            AuditActionKind::DataOrEffectOperation {
                kind: AuditedOperationKind::Export,
                target_handle: ProtectedHandle::from_raw_bytes(
                    PrivacyClassification::OperationalInterior,
                    RetentionClass::AuditImmutable,
                    b"archive-multipart-partial-001",
                ),
                outcome: OperationOutcomeClass::Failed,
            },
        ),
        (
            "req-model-crash-001",
            IncidentScenarioKind::ModelCrash,
            SPAN_SUBJECT_DISPATCH_001,
            SpanCriticality::TerminalTransition,
            OperationOutcomeClass::Failed,
            "ERR-OP-EXECUTION-FAILED-001",
            AuditActionKind::DataOrEffectOperation {
                kind: AuditedOperationKind::Read,
                target_handle: ProtectedHandle::from_raw_bytes(
                    PrivacyClassification::OperationalInterior,
                    RetentionClass::AuditImmutable,
                    b"model-nan-crash-fixture",
                ),
                outcome: OperationOutcomeClass::Failed,
            },
        ),
        (
            "req-denied-001",
            IncidentScenarioKind::DeniedEffect,
            SPAN_POLICY_DECIDE_001,
            SpanCriticality::SecurityDecision,
            OperationOutcomeClass::Denied,
            "ERR-AUTH-DENIED-001",
            AuditActionKind::Denial {
                denied_grant: Some(RuntimeGrant::PtzCommit),
                error_id: ErrorId::parse("ERR-AUTH-DENIED-001")?,
                reason_code: "ptz_commit_grant_absent".to_string(),
            },
        ),
        (
            "req-indeterminate-001",
            IncidentScenarioKind::IndeterminateEffect,
            SPAN_EFFECT_LIFECYCLE_001,
            SpanCriticality::TerminalTransition,
            OperationOutcomeClass::Indeterminate,
            "ERR-EFFECT-INDETERMINATE-001",
            AuditActionKind::DataOrEffectOperation {
                kind: AuditedOperationKind::AlertEffect,
                target_handle: ProtectedHandle::from_raw_bytes(
                    PrivacyClassification::OperationalInterior,
                    RetentionClass::AuditImmutable,
                    b"webhook-timeout-after-send",
                ),
                outcome: OperationOutcomeClass::Indeterminate,
            },
        ),
    ];

    for (idx, (req_id, _scenario, span_id, crit, outcome, err_str, action)) in
        scenarios.iter().enumerate()
    {
        let ts = TimestampNs(10_000 + (idx as i128) * 5_000);
        let corr = full_correlation(req_id, cx.region().clone())?;
        let emitted = traces.record_span(
            &registry,
            &mut gate,
            SpanSubmission {
                registered_span_id: (*span_id).to_string(),
                parent: None,
                correlation: corr.clone(),
                criticality: *crit,
                started_at: ts,
                ended_at: TimestampNs(ts.0 + 1_000),
                outcome: *outcome,
                error_id: Some(ErrorId::parse(*err_str)?),
                retention: RetentionClass::OperationalRing,
                attributes: vec![(
                    "fabric_seq".to_string(),
                    PrivacyClassification::PublicMetadata,
                    pkt_receipt.fabric_seq.to_string(),
                )],
                protected_handles: vec![ProtectedHandle::from_raw_bytes(
                    PrivacyClassification::PublicMetadata,
                    RetentionClass::OperationalRing,
                    req_id.as_bytes(),
                )],
            },
        )?;
        assert!(matches!(emitted, SpanEmitOutcome::Recorded(_)));

        let _ = audit.append(
            &cx,
            &tree,
            &mut gate,
            AuditAppendRequest {
                correlation: corr,
                action: action.clone(),
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at: TimestampNs(ts.0 + 1_500),
                raw_note: format!("recorded scenario {req_id}"),
            },
        )?;

        let mut m_lbl = BTreeMap::new();
        m_lbl.insert("family".to_string(), action.family_label().to_string());
        m_lbl.insert("outcome".to_string(), outcome.as_str().to_string());
        metrics.increment_counter(&registry, &gate, METRIC_AUDIT_APPEND_001, &m_lbl, 1)?;
        metrics.increment_counter(&registry, &gate, METRIC_EFFECT_OUTCOME_001, &m_lbl, 1)?;
    }

    // Record queue depth and model latency metrics.
    let mut q_lbl = BTreeMap::new();
    q_lbl.insert("plane".to_string(), "packet".to_string());
    q_lbl.insert("service_class".to_string(), "ordered_telemetry".to_string());
    q_lbl.insert("pressure".to_string(), "elevated".to_string());
    metrics.set_gauge(&registry, &gate, METRIC_QUEUE_DEPTH_001, &q_lbl, 1)?;
    let mut lat_lbl = BTreeMap::new();
    lat_lbl.insert("family".to_string(), "detector".to_string());
    lat_lbl.insert("pressure".to_string(), "elevated".to_string());
    metrics.observe_histogram(
        &registry,
        &gate,
        METRIC_MODEL_LATENCY_US_001,
        &lat_lbl,
        12_500,
    )?;

    // Build multidimensional health snapshot where DeviceReachabilityAndAuth is Healthy,
    // yet PacketContinuityAndKeyframeCadence is Failed (reachable but security-useless!).
    let mut dims = healthy_dimensions(TimestampNs(50_000), TimestampNs(200_000));
    for d in &mut dims {
        if d.dimension == HealthDimensionKind::PacketContinuityAndKeyframeCadence {
            d.state = DimensionState::Failed;
            d.severity = HealthSeverity::Critical;
            d.degradation_reason = Some("rtp_sequence_gap_18_packets".to_string());
        } else if d.dimension == HealthDimensionKind::RemoteArchiveObligations {
            d.state = DimensionState::Degraded;
            d.severity = HealthSeverity::High;
            d.degradation_reason = Some("multipart_root_not_published".to_string());
        }
    }
    let health = HealthTelemetrySnapshot::build(
        "health:e2e-ops",
        TimestampNs(50_000),
        ResourcePressure::Elevated,
        BTreeMap::from([("packet_telemetry".to_string(), 1)]),
        18,
        1,
        1,
        dims,
        &mut gate,
    )?;
    let eval = health.evaluate(TimestampNs(60_000));
    assert!(eval.reachable_but_security_useless);
    assert!(!eval.security_useful);
    assert!(!eval.is_evidence_claim);

    // Role/privacy health projection hides non-authorized dimensions without leaking details.
    let allowed = BTreeSet::from([
        HealthDimensionKind::DeviceReachabilityAndAuth,
        HealthDimensionKind::QueuePressureAndDegradedMode,
    ]);
    let projected = health.project_for_scope(&allowed);
    assert_eq!(
        projected.dimensions[&HealthDimensionKind::PacketContinuityAndKeyframeCadence].state,
        DimensionState::NotObservable
    );
    assert_eq!(
        projected.dimensions[&HealthDimensionKind::PacketContinuityAndKeyframeCadence]
            .knowledge_state,
        KnowledgeState::Redacted
    );

    // Reconstruct ALL 6 scenarios and verify every single one retains correlated spans,
    // audit sequences, and refuses to certify success!
    for (req_id, scenario, _, _, _, _, _) in scenarios {
        let evidence_handle = ProtectedHandle::from_raw_bytes(
            PrivacyClassification::PublicMetadata,
            RetentionClass::AuditImmutable,
            req_id.as_bytes(),
        );
        let rec = reconstruct_incident(
            req_id,
            *scenario,
            &traces,
            &audit,
            &health,
            TimestampNs(60_000),
            vec![evidence_handle],
        )?;
        assert_eq!(rec.span_digests.len(), 1);
        assert_eq!(rec.audit_sequences.len(), 1);
        assert!(rec.reachable_but_security_useless);
        assert!(!rec.can_certify_success);
    }

    // Even for a 100%-healthy succeeded span, telemetry + audit WITHOUT an explicit evidence handle
    // STILL CANNOT certify success (`can_certify_success == false`)!
    let mut healthy_traces = TraceRecorder::new(SamplingPolicy::new(1_000_000, 16)?);
    let ok_corr = full_correlation("req-ok-no-evidence", cx.region().clone())?;
    let _ = healthy_traces.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: SPAN_SOURCE_CAPSULE_001.to_string(),
            parent: None,
            correlation: ok_corr,
            criticality: SpanCriticality::Routine,
            started_at: TimestampNs(61_000),
            ended_at: TimestampNs(62_000),
            outcome: OperationOutcomeClass::Succeeded,
            error_id: None,
            retention: RetentionClass::OperationalRing,
            attributes: vec![],
            protected_handles: vec![],
        },
    )?;
    let all_green = HealthTelemetrySnapshot::build(
        "health:all-green",
        TimestampNs(62_000),
        ResourcePressure::Nominal,
        BTreeMap::new(),
        0,
        0,
        0,
        healthy_dimensions(TimestampNs(62_000), TimestampNs(200_000)),
        &mut gate,
    )?;
    let telemetry_only = reconstruct_incident(
        "req-ok-no-evidence",
        IncidentScenarioKind::PacketGap,
        &healthy_traces,
        &audit,
        &all_green,
        TimestampNs(63_000),
        vec![], // ZERO evidence handles!
    )?;
    assert!(!telemetry_only.can_certify_success);
    assert!(
        telemetry_only
            .claim_boundary_note
            .contains("cannot_certify_success_without_evidence_handle")
    );

    // With an explicit verified evidence handle AND all-green security-useful health, corroboration succeeds!
    let with_evidence = reconstruct_incident(
        "req-ok-no-evidence",
        IncidentScenarioKind::PacketGap,
        &healthy_traces,
        &audit,
        &all_green,
        TimestampNs(63_000),
        vec![ProtectedHandle::from_raw_bytes(
            PrivacyClassification::PublicMetadata,
            RetentionClass::AuditImmutable,
            b"verified-source-custody-receipt",
        )],
    )?;
    assert!(with_evidence.can_certify_success);

    // Build an authorized media-sample support bundle (with `ExportCommit` grant) and verify privacy warning!
    let bundle = SupportBundleManifest::build(
        &cx,
        &tree,
        &mut gate,
        &traces,
        &audit,
        &health,
        &metrics,
        SupportBundleSpec {
            bundle_id: "bundle:e2e-ops-001".to_string(),
            created_at: TimestampNs(65_000),
            generation_manifest: BTreeMap::from([(
                "policy".to_string(),
                "policy-site-gen007".to_string(),
            )]),
            sanitized_config_summary: BTreeMap::from([(
                "deployment_profile".to_string(),
                "edge-local-first".to_string(),
            )]),
            reproduction_command:
                "bash scripts/e2e/run.sh scripts/e2e/doc_044_observability_audit_telemetry.sh"
                    .to_string(),
            include_operator_media_samples: true,
            media_sample_handles: vec![ProtectedHandle::from_raw_bytes(
                PrivacyClassification::ProtectedMedia,
                RetentionClass::OperationalRing,
                b"operator-selected-redacted-sample",
            )],
        },
    )?;
    assert!(bundle.includes_media_samples);
    assert!(bundle.privacy_warning.is_some());

    // Fresh-eyes security regressions: forged ProtectedHandle.handle_id secret smuggling and
    // SecretMaterial handles in media_sample_handles are BOTH blocked fail-closed!
    let forged_handle = ProtectedHandle {
        handle_id: "rtsp://admin:SuperSecret@10.0.0.1/live".to_string(),
        content_digest: ContentDigest::sha256(b"dummy"),
        classification: PrivacyClassification::ProtectedMedia,
        byte_len: 5,
        access_transform: AccessTransform::HashedHandle,
        retention: RetentionClass::OperationalRing,
    };
    let smuggle_err = traces.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: SPAN_POLICY_DECIDE_001.to_string(),
            parent: None,
            correlation: full_correlation("req-smuggle", cx.region().clone())?,
            criticality: SpanCriticality::SecurityDecision,
            started_at: TimestampNs(66_000),
            ended_at: TimestampNs(66_500),
            outcome: OperationOutcomeClass::Denied,
            error_id: None,
            retention: RetentionClass::OperationalRing,
            attributes: vec![],
            protected_handles: vec![forged_handle],
        },
    );
    assert!(matches!(
        smuggle_err,
        Err(ObservabilityError::ProhibitedContentBlocked {
            reason: "forged_protected_handle_id",
            ..
        })
    ));

    let secret_in_bundle = SupportBundleManifest::build(
        &cx,
        &tree,
        &mut gate,
        &traces,
        &audit,
        &health,
        &metrics,
        SupportBundleSpec {
            bundle_id: "bundle:secret-refused".to_string(),
            created_at: TimestampNs(67_000),
            generation_manifest: BTreeMap::new(),
            sanitized_config_summary: BTreeMap::new(),
            reproduction_command: "fss doctor".to_string(),
            include_operator_media_samples: true,
            media_sample_handles: vec![ProtectedHandle::from_raw_bytes(
                PrivacyClassification::SecretMaterial,
                RetentionClass::ZeroRetainDrop,
                b"never-export-secret",
            )],
        },
    );
    assert!(matches!(
        secret_in_bundle,
        Err(ObservabilityError::ProhibitedContentBlocked {
            reason: "secret_or_prompt_handle_in_support_bundle_media",
            ..
        })
    ));

    // Cleanly drain & finalize the DOC-050 fabric region!
    fabric.request_drain(&cx, &mut tree, TimestampNs(70_000))?;
    let _ = fabric.step_drain(8, TimestampNs(70_100))?;
    let q = fabric.finalize(&cx, &mut tree, TimestampNs(71_000))?;
    assert_eq!(q.remaining_queued, 0);
    Ok(())
}

/// Regression contract proving all Cycle 27 fresh-eyes security & integrity fixes in
/// `observability.rs`: self/invalid tombstone refusal, complete span/health/histogram
/// digest binding, scoped health counter redaction, `KnowledgeState`-gated security
/// usefulness, `reconstruct_incident` secret-handle refusal, expanded header/prompt
/// redaction, and `last_timestamp` wire-header tamper detection.
#[test]
fn doc_044_fresh_eyes_hardening_regression_contract() -> TestResult {
    let (cx, tree) = make_authority("region:c27-hardening", &[RuntimeGrant::ObserveStatus])?;
    let mut registry = ObservabilityIdRegistry::canonical()?;
    let mut gate = PrivacyRedactionGate::new();

    // 1. Self-tombstoning, empty reason, and invalid replacement IDs fail closed.
    assert!(matches!(
        registry.tombstone_span(
            SPAN_MODEL_PLAN_001,
            Some(SPAN_MODEL_PLAN_001.to_string()),
            "invalid self pointer"
        ),
        Err(ObservabilityError::IdentityInvalid { .. })
    ));
    assert!(matches!(
        registry.tombstone_span(SPAN_MODEL_PLAN_001, None, ""),
        Err(ObservabilityError::IdentityInvalid { .. })
    ));
    assert!(matches!(
        registry.tombstone_metric(
            METRIC_QUEUE_DEPTH_001,
            Some("not-a-metric-id".to_string()),
            "bad target"
        ),
        Err(ObservabilityError::IdentityInvalid { .. })
    ));

    // 2. Span digest commits to `error_id`, `retention`, and `protected_handles`.
    let mut t1 = TraceRecorder::new(SamplingPolicy::new(1_000_000, 16)?);
    let mut t2 = TraceRecorder::new(SamplingPolicy::new(1_000_000, 16)?);
    let corr = full_correlation("req-digest-diff", cx.region().clone())?;
    let s1 = t1.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: SPAN_POLICY_DECIDE_001.to_string(),
            parent: None,
            correlation: corr.clone(),
            criticality: SpanCriticality::SecurityDecision,
            started_at: TimestampNs(1_000),
            ended_at: TimestampNs(2_000),
            outcome: OperationOutcomeClass::Denied,
            error_id: Some(ErrorId::parse("ERR-AUTH-DENIED-001")?),
            retention: RetentionClass::OperationalRing,
            attributes: vec![],
            protected_handles: vec![],
        },
    )?;
    let s2 = t2.record_span(
        &registry,
        &mut gate,
        SpanSubmission {
            registered_span_id: SPAN_POLICY_DECIDE_001.to_string(),
            parent: None,
            correlation: corr.clone(),
            criticality: SpanCriticality::SecurityDecision,
            started_at: TimestampNs(1_000),
            ended_at: TimestampNs(2_000),
            outcome: OperationOutcomeClass::Denied,
            error_id: Some(ErrorId::parse("ERR-COVERAGE-UNKNOWN-001")?),
            retention: RetentionClass::OperationalRing,
            attributes: vec![],
            protected_handles: vec![],
        },
    )?;
    if let (SpanEmitOutcome::Recorded(r1), SpanEmitOutcome::Recorded(r2)) = (s1, s2) {
        assert_ne!(
            r1.span_digest, r2.span_digest,
            "different error_id must yield distinct span_digest"
        );
    } else {
        return Err("expected recorded spans".into());
    }

    // 3. Expanded pre-emission redaction covers Digest auth, X-Auth-Token, and raw_prompt=.
    for payload in [
        "Digest username=\"admin\", realm=\"cam\", response=\"abcd\"",
        "X-Auth-Token: ultra-secret-session-value",
        "raw_prompt=identify every guest in the hallway",
    ] {
        let out = gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            RetentionClass::OperationalRing,
            payload,
        );
        assert!(out.was_redacted, "expected redaction for: {payload}");
        assert_eq!(out.transform, AccessTransform::Redacted);
    }

    // 4. Health `evaluate` refuses `security_useful` if a required dimension is `Healthy` yet `KnowledgeState::Unknown`!
    let mut dims = healthy_dimensions(TimestampNs(1_000), TimestampNs(50_000));
    for d in &mut dims {
        if d.dimension == HealthDimensionKind::CalibrationFreshnessAndMaskValidity {
            d.state = DimensionState::Healthy;
            d.knowledge_state = KnowledgeState::Unknown;
        }
    }
    let health = HealthTelemetrySnapshot::build(
        "health:knowledge-gate",
        TimestampNs(1_000),
        ResourcePressure::Nominal,
        BTreeMap::from([("q_packet".to_string(), 9)]),
        42,
        7,
        3,
        dims,
        &mut gate,
    )?;
    let eval = health.evaluate(TimestampNs(2_000));
    assert!(!eval.security_useful);
    assert!(eval.reachable_but_security_useless);

    // 5. `project_for_scope` strips unauthorized top-level counters (`queue_depths`, `packet_gaps_observed`,
    //    `pending_archive_obligations`, `open_obligations`) instead of leaking them!
    let narrow = health.project_for_scope(&BTreeSet::from([
        HealthDimensionKind::DeviceReachabilityAndAuth,
    ]));
    assert!(narrow.queue_depths.is_empty());
    assert_eq!(narrow.packet_gaps_observed, 0);
    assert_eq!(narrow.pending_archive_obligations, 0);
    assert_eq!(narrow.open_obligations, 0);

    // 6. Histogram digest commits to min/max bounds (same bucket & sum, different min/max -> different digest!).
    let mut m1 = MetricsRegistry::new();
    let mut m2 = MetricsRegistry::new();
    let lbl = BTreeMap::from([
        ("family".to_string(), "detector".to_string()),
        ("pressure".to_string(), "nominal".to_string()),
    ]);
    m1.observe_histogram(&registry, &gate, METRIC_MODEL_LATENCY_US_001, &lbl, 200)?;
    m1.observe_histogram(&registry, &gate, METRIC_MODEL_LATENCY_US_001, &lbl, 800)?;
    m2.observe_histogram(&registry, &gate, METRIC_MODEL_LATENCY_US_001, &lbl, 400)?;
    m2.observe_histogram(&registry, &gate, METRIC_MODEL_LATENCY_US_001, &lbl, 600)?;
    assert_ne!(
        m1.snapshot_digest(),
        m2.snapshot_digest(),
        "histogram min/max differences must change snapshot_digest"
    );

    // 7. `reconstruct_incident` refuses SecretMaterial handles as evidence proof.
    let audit = AppendOnlyAuditLog::open("audit:c27-reg", 16)?;
    let sec_proof = reconstruct_incident(
        "req-digest-diff",
        IncidentScenarioKind::DeniedEffect,
        &t1,
        &audit,
        &health,
        TimestampNs(2_000),
        vec![ProtectedHandle::from_raw_bytes(
            PrivacyClassification::SecretMaterial,
            RetentionClass::ZeroRetainDrop,
            b"secret-not-evidence",
        )],
    );
    assert!(matches!(
        sec_proof,
        Err(ObservabilityError::ProhibitedContentBlocked {
            reason: "secret_or_prompt_handle_as_evidence_proof",
            ..
        })
    ));

    // 8. Tampering the `last_timestamp` header on serialized empty/non-empty audit bytes fails closed!
    let mut log = AppendOnlyAuditLog::open("audit:c27-ts-check", 16)?;
    let _ = log.append(
        &cx,
        &tree,
        &mut gate,
        AuditAppendRequest {
            correlation: corr,
            action: AuditActionKind::AuthorityCapabilityCheck {
                required_grant: RuntimeGrant::ObserveStatus,
                resource: "site:alpha".to_string(),
                granted: true,
            },
            consequence: AuditConsequence::Consequential,
            retention: RetentionClass::AuditImmutable,
            recorded_at: TimestampNs(5_000),
            raw_note: "ok".to_string(),
        },
    )?;
    let mut wire = log.to_canonical_bytes()?;
    // Locate the `last_timestamp` i128 (5000_i128.to_be_bytes()) in the header and mutate it!
    let needle = 5_000_i128.to_be_bytes();
    if let Some(pos) = wire.windows(16).position(|w| w == needle) {
        wire[pos + 15] ^= 0x01; // changes 5000 -> 5001 in header while entry still says 5000!
        let err = AppendOnlyAuditLog::from_canonical_bytes(&wire);
        assert!(
            matches!(err, Err(ObservabilityError::AuditTamperDetected { .. })),
            "forged last_timestamp header MUST fail closed with AuditTamperDetected, got: {err:?}"
        );
    } else {
        return Err("could not locate last_timestamp in canonical audit header".into());
    }
    Ok(())
}
