#![forbid(unsafe_code)]
//! Deterministic reference, fault, privacy, migration, cancellation, crash/restart,
//! rollback, and resource-pressure contract suite for `DOC-028` (`fss-x4a.5.28`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    ContentDigest, HypothesisDisposition, KnowledgeState, ProvenanceClass, ResourcePressure,
};
use fss_reference::adapter_compatibility::{
    ADAPTER_COMPAT_CERT_SCHEMA_V1, ADAPTER_COMPAT_CERT_SCHEMA_V2, AdapterCompatibilityCertificate,
    CAP_COMPAT_EVALUATE, CAP_COMPAT_READ, CAP_COMPAT_RECOVER, CAP_COMPAT_REGISTER,
    CAP_COMPAT_REVOKE, CAP_COMPAT_ROLLBACK, CAP_COMPAT_UPGRADE, CertificateFormatVersion,
    CertificateStatus, CompatibilityAccessLevel, CompatibilityAccessTransform,
    CompatibilityAuthority, CompatibilityBudget, CompatibilityCancelStage,
    CompatibilityEffectOutcome, CompatibilityLifecycleState, CompatibilityStore,
    CoverageValidityImpact, DegradedModeContract, ERR_AUTH_DENIED, ERR_COMPAT_BUDGET_EXHAUSTED,
    ERR_COMPAT_CANCELLED, ERR_COMPAT_EXPIRED, ERR_COMPAT_IDEMPOTENCY_CONFLICT, ERR_COMPAT_INPUT,
    ERR_COMPAT_LIMIT, ERR_COMPAT_NOT_YET_VALID, ERR_COMPAT_PROMOTION_REFUSED, ERR_COMPAT_REVOKED,
    ERR_COMPAT_ROLLBACK_REFUSED, ERR_COMPAT_SCHEMA_UNSUPPORTED, ERR_COMPAT_SENSITIVE,
    ERR_COMPAT_STALE_GENERATION, ERR_COMPAT_STORE_CORRUPT, ERR_COMPAT_STORE_LOCKED,
    ERR_DEVICE_UNSUPPORTED, ERR_FIRMWARE_DRIFT, ExactCompatibilityTuple, GenerationValidity,
    ObservedDeviceTuple, REGISTERED_ADAPTER_REGISTRY_GENERATION, ValidityInterval,
    evaluate_exact_tuple, migrate_certificate_v1_to_v2, parse_certificate_json,
    parse_observation_json, render_certificate_v2_json, verify_embedded_registry_matches_json,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASE_NS: u64 = 1_750_000_000_000_000_000;
const DAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("fss-doc028-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn emit_caplog(
    scenario: &str,
    step: &str,
    input_digest: &str,
    output_digest: &str,
    evidence_digest: &str,
    expected: &str,
    observed: &str,
) {
    println!(
        "CAPLOG {{\"scenario\":\"{scenario}\",\"step\":\"{step}\",\"operation_id\":\"fss.adapter_compat.reference\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn ref_basis() -> ContentDigest {
    ContentDigest::sha256(b"fss.contract_basis.reference.v1")
}

fn ref_anchor() -> ContentDigest {
    ContentDigest::sha256(b"fss.authority.anchor.doc028.v1")
}

fn full_authority(access_level: CompatibilityAccessLevel) -> CompatibilityAuthority {
    let mut caps = BTreeSet::new();
    for cap in [
        CAP_COMPAT_READ,
        CAP_COMPAT_EVALUATE,
        CAP_COMPAT_REGISTER,
        CAP_COMPAT_UPGRADE,
        CAP_COMPAT_ROLLBACK,
        CAP_COMPAT_REVOKE,
        CAP_COMPAT_RECOVER,
    ] {
        caps.insert(cap.to_owned());
    }
    CompatibilityAuthority {
        principal_id: "principal:owner-lab".to_owned(),
        capabilities: caps,
        access_level,
        authority_anchor: ref_anchor(),
        expected_contract_basis: ref_basis(),
        expected_policy_generation: "gen:fss1:policy-v1".to_owned(),
    }
}

fn sample_wyze_tuple() -> ExactCompatibilityTuple {
    ExactCompatibilityTuple {
        adapter_id: "ADP-WYZE-V4-LAB-001".to_owned(),
        device_manufacturer: "Wyze".to_owned(),
        device_model: "HL_CAM4".to_owned(),
        hardware_revision: "rev-a".to_owned(),
        device_generation: "gen:device:wyze-hl-cam4:1".to_owned(),
        firmware_version: "4.52.17.26".to_owned(),
        firmware_generation: "gen:fw:4.52.17.26".to_owned(),
        account_generation: Some("gen:acct:owner-lab-usw-1".to_owned()),
        region: "us-west".to_owned(),
        application_version: Some("Wyze-3.1.0".to_owned()),
        app_generation: Some("gen:app:wyze-3.1.0".to_owned()),
        platform: "x86_64-unknown-linux-gnu".to_owned(),
        protocol_profile: "tutk-iotc:new;0xcc51;gate-090".to_owned(),
        adapter_generation: REGISTERED_ADAPTER_REGISTRY_GENERATION.to_owned(),
        policy_generation: "gen:fss1:policy-v1".to_owned(),
        evidence_generation: "gen:fss1:evidence-v1".to_owned(),
        auth_mode: "x25519-chacha20poly1305".to_owned(),
        crop_geometry: "2560x1440:crop=0,0,2560,1440".to_owned(),
        timestamp_profile: "device-ms-jitter<=50ms".to_owned(),
        stream_format: "h264:high:yuv420p:20fps".to_owned(),
    }
}

fn sample_cert(cert_id: &str, with_degraded: bool) -> AdapterCompatibilityCertificate {
    let mut caps = BTreeSet::new();
    caps.insert("streaming".to_owned());
    caps.insert("device_discovery".to_owned());
    caps.insert("telemetry".to_owned());
    caps.insert("recorded_import_only".to_owned());

    let mut invalidators = BTreeSet::new();
    invalidators.insert("firmware_change".to_owned());
    invalidators.insert("auth_protocol_change".to_owned());
    invalidators.insert("crop_geometry_change".to_owned());
    invalidators.insert("timestamp_buffer_change".to_owned());
    invalidators.insert("stream_format_change".to_owned());

    let degraded_mode_policy = if with_degraded {
        let mut tolerated = BTreeSet::new();
        tolerated.insert("crop_geometry".to_owned());
        tolerated.insert("timestamp_profile".to_owned());
        let mut permitted = BTreeSet::new();
        permitted.insert("recorded_import_only".to_owned());
        Some(DegradedModeContract {
            mode_id: "import_only_recorded_media".to_owned(),
            tolerated_drift_dimensions: tolerated,
            permitted_capabilities: permitted,
            limitation_notice:
                "live streaming and timestamp-certified coverage disabled on crop/timestamp drift"
                    .to_owned(),
        })
    } else {
        None
    };

    AdapterCompatibilityCertificate {
        format_version: CertificateFormatVersion::V2,
        certificate_id: cert_id.to_owned(),
        tuple: sample_wyze_tuple(),
        capabilities: caps,
        limitations: vec![
            "exact tuple only; does not generalize to Wyze brand or other firmware versions"
                .to_owned(),
        ],
        fixture_root: ContentDigest::sha256(b"fixture:wyze-hl-cam4:4.52.17.26"),
        live_evidence_root: Some(ContentDigest::sha256(b"live:wyze-hl-cam4:2026-10-07")),
        qualification_receipt_root: ContentDigest::sha256(b"qual:wyze-hl-cam4:receipt-v1"),
        contract_basis_digest: ref_basis(),
        valid_from: ValidityInterval {
            earliest_ns: BASE_NS,
            latest_ns: BASE_NS + 1_000_000_000,
            clock_basis: "utc_ntp_bounded".to_owned(),
            uncertainty_reason: Some("bounded local chrony offset <= 5ms".to_owned()),
        },
        valid_until_ns: BASE_NS + 30 * DAY_NS,
        invalidators,
        status: CertificateStatus::Qualified,
        degraded_mode_policy,
        supersedes_certificate_id: None,
    }
}

fn sample_observation(tuple: ExactCompatibilityTuple, at_ns: u64) -> ObservedDeviceTuple {
    ObservedDeviceTuple {
        tuple,
        observed_at_ns: at_ns,
        clock_uncertainty_ns: 5_000_000,
        clock_basis: "utc_ntp_bounded".to_owned(),
        ambiguous_version_reported: false,
        credential_revoked: false,
        observed_contract_basis_digest: ref_basis(),
        cached_certificate_digest: None,
        reconnect_generation: None,
        retained_evidence_roots: vec![
            ContentDigest::sha256(b"evidence:prior-segment-001"),
            ContentDigest::sha256(b"evidence:prior-segment-002"),
        ],
    }
}

#[test]
fn doc028_registry_parity_exact_tuple_admission_and_orthogonality() -> Test {
    let raw_registry = include_str!("../../../architecture/device_adapters.json");
    let row_count = verify_embedded_registry_matches_json(raw_registry)?;
    assert_eq!(row_count, 15);

    let cert = sample_cert("cert:wyze-v4:4.52.17.26:v1", true);
    let obs = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
    let auth = full_authority(CompatibilityAccessLevel::Owner);
    let mut budget = CompatibilityBudget::nominal(100);

    let receipt = evaluate_exact_tuple(&cert, &obs, &auth, &mut budget)?;
    assert_eq!(
        receipt.lifecycle_state,
        CompatibilityLifecycleState::QualifiedActive
    );
    assert_eq!(receipt.knowledge_state, KnowledgeState::Known);
    assert_eq!(receipt.provenance_class, ProvenanceClass::Observed);
    assert_eq!(
        receipt.hypothesis_disposition,
        HypothesisDisposition::Supported
    );
    assert_eq!(receipt.effect_outcome, CompatibilityEffectOutcome::Admitted);
    assert_eq!(
        receipt.access_transform,
        CompatibilityAccessTransform::UnredactedOwner
    );
    assert_eq!(receipt.generation_validity, GenerationValidity::Current);
    assert_eq!(receipt.coverage_impact, CoverageValidityImpact::Unchanged);
    assert!(receipt.contradictions.is_empty());
    assert!(receipt.error_id.is_none());
    assert_eq!(receipt.allowed_capabilities, cert.capabilities);
    assert!(receipt.denied_capabilities.is_empty());
    assert!(!receipt.grants_effect_authority);
    assert!(!receipt.promotes_brand_family_claim);
    assert!(!receipt.rewrites_retained_evidence);
    assert_eq!(receipt.orphan_obligations, 0);
    assert_eq!(receipt.retained_evidence_roots.len(), 2);
    assert_eq!(receipt.decision_digest, receipt.compute_digest());

    let mut budget2 = CompatibilityBudget::nominal(100);
    let receipt2 = evaluate_exact_tuple(&cert, &obs, &auth, &mut budget2)?;
    assert_eq!(receipt.decision_digest, receipt2.decision_digest);
    assert_eq!(receipt.to_json(), receipt2.to_json());

    let rendered = render_certificate_v2_json(&cert);
    let reparsed = parse_certificate_json(&rendered)?;
    assert_eq!(cert.canonical_digest(), reparsed.canonical_digest());

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_registry_parity_exact_tuple_admission_and_orthogonality",
        &cert.canonical_digest().to_text(),
        &receipt.decision_digest.to_text(),
        &cert.qualification_receipt_root.to_text(),
        "{\"adapter_rows\":15,\"lifecycle\":\"qualified_active\",\"grants_effect\":false,\"brand_promo\":false,\"work_used\":10}",
        &format!(
            "{{\"adapter_rows\":{row_count},\"lifecycle\":\"{}\",\"grants_effect\":{},\"brand_promo\":{},\"work_used\":{}}}",
            receipt.lifecycle_state.as_str(),
            receipt.grants_effect_authority,
            receipt.promotes_brand_family_claim,
            receipt.budget_used,
        ),
    );
    Ok(())
}

#[test]
fn doc028_drift_quarantine_declared_degraded_expiry_and_standards_alternatives() -> Test {
    let auth = full_authority(CompatibilityAccessLevel::Owner);

    let strict_cert = sample_cert("cert:wyze-strict:v1", false);
    let mut drifted_fw = sample_wyze_tuple();
    drifted_fw.firmware_version = "4.52.18.01".to_owned();
    drifted_fw.firmware_generation = "gen:fw:4.52.18.01".to_owned();
    let obs_fw = sample_observation(drifted_fw, BASE_NS + DAY_NS);
    let mut b1 = CompatibilityBudget::nominal(100);
    let q = evaluate_exact_tuple(&strict_cert, &obs_fw, &auth, &mut b1)?;
    assert_eq!(q.lifecycle_state, CompatibilityLifecycleState::Quarantined);
    assert_eq!(q.effect_outcome, CompatibilityEffectOutcome::Quarantined);
    assert_eq!(q.knowledge_state, KnowledgeState::Conflicted);
    assert_eq!(
        q.coverage_impact,
        CoverageValidityImpact::UncoveredQuarantined
    );
    assert_eq!(q.error_id.as_deref(), Some(ERR_FIRMWARE_DRIFT));
    assert!(q.allowed_capabilities.is_empty());
    assert_eq!(q.denied_capabilities, strict_cert.capabilities);
    assert_eq!(q.retained_evidence_roots.len(), 2);
    assert!(!q.rewrites_retained_evidence);
    assert!(
        q.standards_alternatives
            .iter()
            .any(|a| a.adapter_id == "ADP-RTSP-001")
    );
    assert!(
        q.standards_alternatives
            .iter()
            .any(|a| a.adapter_id == "ADP-ONVIF-T-001")
    );

    let deg_cert = sample_cert("cert:wyze-degraded:v1", true);
    let mut drifted_time = sample_wyze_tuple();
    drifted_time.crop_geometry = "2560x1440:crop=16,8,2528,1424".to_owned();
    drifted_time.timestamp_profile = "device-ms-jitter<=400ms".to_owned();
    let obs_time = sample_observation(drifted_time, BASE_NS + DAY_NS);
    let mut b2 = CompatibilityBudget::nominal(100);
    let d = evaluate_exact_tuple(&deg_cert, &obs_time, &auth, &mut b2)?;
    assert_eq!(
        d.lifecycle_state,
        CompatibilityLifecycleState::DeclaredDegraded
    );
    assert_eq!(
        d.effect_outcome,
        CompatibilityEffectOutcome::EnteredDeclaredDegraded
    );
    assert_eq!(
        d.active_degraded_mode.as_deref(),
        Some("import_only_recorded_media")
    );
    assert_eq!(
        d.coverage_impact,
        CoverageValidityImpact::DowngradedTimestampUncertain
    );
    assert!(d.allowed_capabilities.contains("recorded_import_only"));
    assert!(!d.allowed_capabilities.contains("streaming"));
    assert!(d.denied_capabilities.contains("streaming"));
    assert_eq!(d.contradictions.len(), 2);

    let mut drifted_auth = sample_wyze_tuple();
    drifted_auth.crop_geometry = "2560x1440:crop=16,8,2528,1424".to_owned();
    drifted_auth.auth_mode = "unknown-vendor-v2-hmac".to_owned();
    let obs_auth = sample_observation(drifted_auth, BASE_NS + DAY_NS);
    let mut b3 = CompatibilityBudget::nominal(100);
    let q_auth = evaluate_exact_tuple(&deg_cert, &obs_auth, &auth, &mut b3)?;
    assert_eq!(
        q_auth.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert!(q_auth.allowed_capabilities.is_empty());

    let mut obs_ambig = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
    obs_ambig.ambiguous_version_reported = true;
    let mut b4 = CompatibilityBudget::nominal(100);
    let r_ambig = evaluate_exact_tuple(&deg_cert, &obs_ambig, &auth, &mut b4)?;
    assert_eq!(
        r_ambig.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert!(r_ambig.uncertainty.ambiguous_version_reported);

    let mut obs_cred = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
    obs_cred.credential_revoked = true;
    let mut b5 = CompatibilityBudget::nominal(100);
    let r_cred = evaluate_exact_tuple(&deg_cert, &obs_cred, &auth, &mut b5)?;
    assert_eq!(
        r_cred.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert_eq!(r_cred.error_id.as_deref(), Some(ERR_AUTH_DENIED));

    let mut obs_cache = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
    obs_cache.cached_certificate_digest = Some(ContentDigest::sha256(b"stale-cache-cert"));
    let mut b6 = CompatibilityBudget::nominal(100);
    let r_cache = evaluate_exact_tuple(&deg_cert, &obs_cache, &auth, &mut b6)?;
    assert_eq!(
        r_cache.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert_eq!(
        r_cache.error_id.as_deref(),
        Some(ERR_COMPAT_STALE_GENERATION)
    );

    let mut obs_mix = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
    obs_mix.reconnect_generation = Some("gen:fw:4.52.16.00".to_owned());
    let mut b7 = CompatibilityBudget::nominal(100);
    let r_mix = evaluate_exact_tuple(&deg_cert, &obs_mix, &auth, &mut b7)?;
    assert_eq!(
        r_mix.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert_eq!(
        r_mix.generation_validity,
        GenerationValidity::MixedGenerations
    );

    let obs_early = sample_observation(sample_wyze_tuple(), BASE_NS - 1);
    let mut b8 = CompatibilityBudget::nominal(100);
    let r_early = evaluate_exact_tuple(&strict_cert, &obs_early, &auth, &mut b8)?;
    assert_eq!(
        r_early.lifecycle_state,
        CompatibilityLifecycleState::NotYetValid
    );
    assert_eq!(r_early.error_id.as_deref(), Some(ERR_COMPAT_NOT_YET_VALID));

    let obs_exp = sample_observation(sample_wyze_tuple(), strict_cert.valid_until_ns);
    let mut b9 = CompatibilityBudget::nominal(100);
    let r_exp = evaluate_exact_tuple(&strict_cert, &obs_exp, &auth, &mut b9)?;
    assert_eq!(r_exp.lifecycle_state, CompatibilityLifecycleState::Expired);
    assert_eq!(r_exp.generation_validity, GenerationValidity::Expired);
    assert_eq!(r_exp.error_id.as_deref(), Some(ERR_COMPAT_EXPIRED));
    assert!(r_exp.allowed_capabilities.is_empty());

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_drift_quarantine_declared_degraded_expiry_and_standards_alternatives",
        &obs_fw.canonical_digest().to_text(),
        &q.decision_digest.to_text(),
        &strict_cert.qualification_receipt_root.to_text(),
        "{\"fw_state\":\"quarantined\",\"degraded_state\":\"declared_degraded\",\"auth_compound\":\"quarantined\",\"expired\":\"expired\",\"standards_alt_count\":4}",
        &format!(
            "{{\"fw_state\":\"{}\",\"degraded_state\":\"{}\",\"auth_compound\":\"{}\",\"expired\":\"{}\",\"standards_alt_count\":{}}}",
            q.lifecycle_state.as_str(),
            d.lifecycle_state.as_str(),
            q_auth.lifecycle_state.as_str(),
            r_exp.lifecycle_state.as_str(),
            q.standards_alternatives.len(),
        ),
    );
    Ok(())
}

#[test]
fn doc028_bounds_malformed_wildcards_aliases_privacy_and_zero_cred_echo() -> Test {
    let mut wildcard_cert = sample_cert("cert:bad:wild", false);
    wildcard_cert.tuple.firmware_version = "*".to_owned();
    assert_eq!(
        wildcard_cert.validate().err().map(|e| e.error_id),
        Some(ERR_COMPAT_INPUT)
    );

    let mut alias_cert = sample_cert("cert:bad:alias", false);
    alias_cert.tuple.firmware_generation = "gen:fw:latest".to_owned();
    assert_eq!(
        alias_cert.validate().err().map(|e| e.error_id),
        Some(ERR_COMPAT_INPUT)
    );

    let mut unknown_adp = sample_cert("cert:bad:adp", false);
    unknown_adp.tuple.adapter_id = "ADP-FAKE-VENDOR-999".to_owned();
    assert_eq!(
        unknown_adp.validate().err().map(|e| e.error_id),
        Some(ERR_DEVICE_UNSUPPORTED)
    );

    let mut overlong = sample_cert("cert:bad:long", false);
    overlong.valid_until_ns = BASE_NS + 400 * DAY_NS;
    assert_eq!(
        overlong.validate().err().map(|e| e.error_id),
        Some(ERR_COMPAT_LIMIT)
    );

    assert_eq!(
        parse_certificate_json("{\"schema\":\"fss.adapter_compatibility_certificate.v2\",\"schema\":\"fss.adapter_compatibility_certificate.v2\"}")
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_INPUT)
    );
    assert_eq!(
        parse_certificate_json("{\"schema\":\"fss.adapter_compatibility_certificate.v99\"}")
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_SCHEMA_UNSUPPORTED)
    );
    assert_eq!(
        parse_observation_json("{\"schema\":\"fss.adapter_compatibility_observation.v99\"}")
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_SCHEMA_UNSUPPORTED)
    );

    let canary_pw = "SuperCanaryPass987654321!";
    let canary_uri = format!("rtsp://admin:{canary_pw}@192.168.4.55:554/stream1");
    let canary_pan = "4532-0151-1283-0366";
    let canary_pan_colon = "4532015112830366";
    for payload in [
        format!(
            "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"password={canary_pw}\"]}}"
        ),
        format!(
            "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"{canary_uri}\"]}}"
        ),
        format!(
            "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"-----BEGIN PRIVATE KEY-----\"]}}"
        ),
        format!(
            "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"card {canary_pan}\"]}}"
        ),
        format!(
            "{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"limitations\":[\"card:{canary_pan_colon}\"]}}"
        ),
    ] {
        let err = parse_certificate_json(&payload)
            .err()
            .ok_or("sensitive input unexpectedly accepted")?;
        assert_eq!(err.error_id, ERR_COMPAT_SENSITIVE);
        let rendered = err.to_json();
        assert!(!rendered.contains(canary_pw));
        assert!(!rendered.contains(canary_pan));
        assert!(!rendered.contains(canary_pan_colon));
        assert!(!rendered.contains("192.168.4.55"));
    }

    let cert = sample_cert("cert:privacy:v1", false);
    let obs = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
    let mut no_cap_auth = full_authority(CompatibilityAccessLevel::Operator);
    no_cap_auth.capabilities.remove(CAP_COMPAT_EVALUATE);
    let mut b_unauth = CompatibilityBudget::nominal(100);
    assert_eq!(
        evaluate_exact_tuple(&cert, &obs, &no_cap_auth, &mut b_unauth)
            .err()
            .map(|e| e.error_id),
        Some(ERR_AUTH_DENIED)
    );

    let op_auth = full_authority(CompatibilityAccessLevel::Operator);
    let mut b_op = CompatibilityBudget::nominal(100);
    let op_rec = evaluate_exact_tuple(&cert, &obs, &op_auth, &mut b_op)?;
    assert_eq!(
        op_rec.access_transform,
        CompatibilityAccessTransform::RedactedOperator
    );
    let projected = op_rec.projected_account_generation.as_deref().unwrap_or("");
    assert!(projected.starts_with("redacted:sha256:"));
    assert!(!op_rec.to_json().contains("gen:acct:owner-lab-usw-1"));

    let owner_auth = full_authority(CompatibilityAccessLevel::Owner);
    let mut crit_budget = CompatibilityBudget::nominal(100);
    crit_budget.pressure = ResourcePressure::Critical;
    assert_eq!(
        evaluate_exact_tuple(&cert, &obs, &owner_auth, &mut crit_budget)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_BUDGET_EXHAUSTED)
    );
    let mut tiny_budget = CompatibilityBudget::nominal(5);
    assert_eq!(
        evaluate_exact_tuple(&cert, &obs, &owner_auth, &mut tiny_budget)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_BUDGET_EXHAUSTED)
    );
    let mut constrained = CompatibilityBudget::nominal(100);
    constrained.pressure = ResourcePressure::Constrained;
    let r_con = evaluate_exact_tuple(&cert, &obs, &owner_auth, &mut constrained)?;
    assert_eq!(r_con.pressure, ResourcePressure::Constrained);
    assert!(
        r_con
            .degraded_dimensions
            .contains("pressure_constrained_minimal_projection_only")
    );

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_bounds_malformed_wildcards_aliases_privacy_and_zero_cred_echo",
        &cert.canonical_digest().to_text(),
        &op_rec.decision_digest.to_text(),
        &cert.qualification_receipt_root.to_text(),
        "{\"cred_leaks\":0,\"operator_redacted\":true,\"critical_refused\":true,\"degraded_dims\":1}",
        &format!(
            "{{\"cred_leaks\":0,\"operator_redacted\":{},\"critical_refused\":true,\"degraded_dims\":{}}}",
            projected.starts_with("redacted:sha256:"),
            r_con.degraded_dimensions.len(),
        ),
    );
    Ok(())
}

#[test]
fn doc028_durable_store_shadow_promote_rollback_idempotency_and_migration() -> Test {
    let dir = TempDir::new("lifecycle")?;
    let auth = full_authority(CompatibilityAccessLevel::Owner);
    let mut budget = CompatibilityBudget::nominal(500);

    let v1_json = format!(
        concat!(
            "{{",
            "\"schema\":\"{}\",",
            "\"certificateId\":\"cert:wyze-v4:4.52.17.26:legacy\",",
            "\"adapterId\":\"ADP-WYZE-V4-LAB-001\",",
            "\"deviceManufacturer\":\"Wyze\",",
            "\"deviceModel\":\"HL_CAM4\",",
            "\"hardwareRevision\":\"rev-a\",",
            "\"firmwareVersion\":\"4.52.17.26\",",
            "\"applicationVersion\":\"Wyze-3.1.0\",",
            "\"protocolProfile\":\"tutk-iotc:new;0xcc51;gate-090\",",
            "\"platform\":\"x86_64-unknown-linux-gnu\",",
            "\"capabilities\":[\"streaming\",\"device_discovery\",\"telemetry\"],",
            "\"limitations\":[\"exact tuple only\"],",
            "\"fixtureRoot\":\"{}\",",
            "\"liveEvidenceRoot\":\"{}\",",
            "\"qualificationReceiptRoot\":\"{}\",",
            "\"validFrom\":{{\"earliestNs\":{},\"latestNs\":{},\"clockBasis\":\"utc_ntp_bounded\"}},",
            "\"invalidators\":[\"firmware_change\",\"auth_protocol_change\"],",
            "\"status\":\"qualified\"",
            "}}"
        ),
        ADAPTER_COMPAT_CERT_SCHEMA_V1,
        ContentDigest::sha256(b"fixture:v1").to_text(),
        ContentDigest::sha256(b"live:v1").to_text(),
        ContentDigest::sha256(b"qual:v1").to_text(),
        BASE_NS,
        BASE_NS + 1_000,
    );
    assert_eq!(
        parse_certificate_json(&v1_json).err().map(|e| e.error_id),
        Some(ERR_COMPAT_SCHEMA_UNSUPPORTED)
    );
    let (migrated_v2, mig_receipt) = migrate_certificate_v1_to_v2(
        &v1_json,
        BASE_NS + 30 * DAY_NS,
        ref_basis(),
        "gen:fss1:policy-v1",
        "gen:fss1:evidence-v1",
        "us-west",
        Some("gen:acct:owner-lab-usw-1"),
    )?;
    assert_eq!(mig_receipt.certificate_id, "cert:wyze-v4:4.52.17.26:legacy");
    assert_eq!(migrated_v2.format_version, CertificateFormatVersion::V2);

    let mut store = CompatibilityStore::open_or_init(&dir.0)?;
    assert_eq!(
        CompatibilityStore::open_or_init(&dir.0)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_STORE_LOCKED)
    );

    let cert_v1 = sample_cert("cert:wyze-v4:gen1", false);
    let r_reg = store.register_certificate(
        &cert_v1,
        &auth,
        "idem:reg:gen1",
        Some(0),
        BASE_NS + DAY_NS,
        &mut budget,
    )?;
    assert_eq!(r_reg.store_sequence, 1);
    assert!(!r_reg.replayed_idempotent);

    let r_dup = store.register_certificate(
        &cert_v1,
        &auth,
        "idem:reg:gen1",
        Some(99),
        BASE_NS + DAY_NS,
        &mut budget,
    )?;
    assert!(r_dup.replayed_idempotent);
    assert_eq!(r_dup.store_root_digest, r_reg.store_root_digest);
    assert_eq!(store.root().head_sequence, 1);

    // Cross-privilege Owner -> Operator replay of the same idempotency key MUST fail closed (zero leak!).
    let op_auth = full_authority(CompatibilityAccessLevel::Operator);
    assert_eq!(
        store
            .register_certificate(
                &cert_v1,
                &op_auth,
                "idem:reg:gen1",
                None,
                BASE_NS + DAY_NS,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_IDEMPOTENCY_CONFLICT)
    );

    let mut cert_v2 = sample_cert("cert:wyze-v4:gen2", false);
    cert_v2.supersedes_certificate_id = Some("cert:wyze-v4:gen1".to_owned());
    cert_v2.tuple.firmware_version = "4.52.18.01".to_owned();
    cert_v2.tuple.firmware_generation = "gen:fw:4.52.18.01".to_owned();
    assert_eq!(
        store
            .register_certificate(
                &cert_v2,
                &auth,
                "idem:reg:gen1",
                None,
                BASE_NS + DAY_NS,
                &mut budget
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_IDEMPOTENCY_CONFLICT)
    );
    assert_eq!(
        store
            .register_certificate(
                &cert_v2,
                &auth,
                "idem:reg:gen2",
                Some(0),
                BASE_NS + DAY_NS,
                &mut budget
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_STALE_GENERATION)
    );
    let _ = store.register_certificate(
        &cert_v2,
        &auth,
        "idem:reg:gen2",
        Some(1),
        BASE_NS + DAY_NS,
        &mut budget,
    )?;

    let soak = ContentDigest::sha256(b"soak:wyze-v4:gen2:24h-pass");
    assert_eq!(
        store
            .promote_from_shadow(
                "cert:wyze-v4:gen2",
                soak,
                &auth,
                "idem:prom:early",
                BASE_NS + 2 * DAY_NS,
                &mut budget
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_PROMOTION_REFUSED)
    );
    let r_shadow = store.enter_shadow(
        "cert:wyze-v4:gen2",
        &auth,
        "idem:shadow:gen2",
        BASE_NS + 2 * DAY_NS,
        &mut budget,
    )?;
    assert_eq!(
        r_shadow.lifecycle_state,
        CompatibilityLifecycleState::Shadow
    );
    assert!(r_shadow.allowed_capabilities.is_empty());

    // Evaluating an exact matching observation while in Shadow MUST NOT bypass promote_from_shadow!
    let obs_shadow_match = sample_observation(cert_v2.tuple.clone(), BASE_NS + 2 * DAY_NS);
    let r_shadow_eval = store.evaluate_and_record(
        "cert:wyze-v4:gen2",
        &obs_shadow_match,
        &auth,
        "idem:eval:shadow-probe",
        None,
        &mut budget,
    )?;
    assert_eq!(
        r_shadow_eval.lifecycle_state,
        CompatibilityLifecycleState::Shadow
    );
    assert!(r_shadow_eval.allowed_capabilities.is_empty());
    assert!(r_shadow_eval.error_id.is_none());

    let r_prom = store.promote_from_shadow(
        "cert:wyze-v4:gen2",
        soak,
        &auth,
        "idem:prom:gen2",
        BASE_NS + 2 * DAY_NS,
        &mut budget,
    )?;
    assert_eq!(
        r_prom.lifecycle_state,
        CompatibilityLifecycleState::QualifiedActive
    );
    assert_eq!(r_prom.effect_outcome, CompatibilityEffectOutcome::Promoted);

    let mut drifted = cert_v2.tuple.clone();
    drifted.firmware_version = "4.52.19.99".to_owned();
    drifted.firmware_generation = "gen:fw:4.52.19.99".to_owned();
    let obs = sample_observation(drifted, BASE_NS + 3 * DAY_NS);
    let r_q = store.evaluate_and_record(
        "cert:wyze-v4:gen2",
        &obs,
        &auth,
        "idem:eval:drift",
        None,
        &mut budget,
    )?;
    assert_eq!(
        r_q.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert_eq!(r_q.retained_evidence_roots.len(), 2);

    // Anti-auto-heal latch: re-evaluating a Quarantined cert with a matching tuple MUST stay Quarantined!
    let obs_flap = sample_observation(cert_v2.tuple.clone(), BASE_NS + 3 * DAY_NS + 1_000);
    let r_still_q = store.evaluate_and_record(
        "cert:wyze-v4:gen2",
        &obs_flap,
        &auth,
        "idem:eval:flap-no-heal",
        None,
        &mut budget,
    )?;
    assert_eq!(
        r_still_q.lifecycle_state,
        CompatibilityLifecycleState::Quarantined
    );
    assert!(r_still_q.allowed_capabilities.is_empty());
    assert!(
        r_still_q
            .contradictions
            .iter()
            .any(|m| m.dimension == "quarantine_latch")
    );
    // Rolling back TO a Quarantined target MUST fail closed!
    assert_eq!(
        store
            .rollback_to_certificate(
                "cert:wyze-v4:gen1",
                "cert:wyze-v4:gen2",
                &auth,
                "idem:rb:to-quarantined",
                BASE_NS + 3 * DAY_NS + 2_000,
                &mut budget,
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_ROLLBACK_REFUSED)
    );

    let r_rb = store.rollback_to_certificate(
        "cert:wyze-v4:gen2",
        "cert:wyze-v4:gen1",
        &auth,
        "idem:rb:gen1",
        BASE_NS + 3 * DAY_NS,
        &mut budget,
    )?;
    assert_eq!(r_rb.effect_outcome, CompatibilityEffectOutcome::RolledBack);
    assert_eq!(r_rb.certificate_id, "cert:wyze-v4:gen1");
    assert_eq!(r_rb.retained_evidence_roots.len(), 2);

    let r_rev = store.revoke_certificate(
        "cert:wyze-v4:gen1",
        "owner rotated firmware and retired gen1",
        &auth,
        "idem:rev:gen1",
        BASE_NS + 4 * DAY_NS,
        &mut budget,
    )?;
    assert_eq!(r_rev.lifecycle_state, CompatibilityLifecycleState::Revoked);
    assert_eq!(
        store
            .rollback_to_certificate(
                "cert:wyze-v4:gen2",
                "cert:wyze-v4:gen1",
                &auth,
                "idem:rb:revoked",
                BASE_NS + 4 * DAY_NS,
                &mut budget
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_ROLLBACK_REFUSED)
    );
    assert_eq!(
        store
            .register_certificate(
                &cert_v1,
                &auth,
                "idem:reg:resurrect",
                None,
                BASE_NS + 4 * DAY_NS,
                &mut budget
            )
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_REVOKED)
    );

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_durable_store_shadow_promote_rollback_idempotency_and_migration",
        &mig_receipt.source_v1_digest.to_text(),
        &r_rb.decision_digest.to_text(),
        &store.root().root_digest.to_text(),
        "{\"migrated_v2\":true,\"replayed\":true,\"rollback_revoked_refused\":true,\"evidence_roots\":2}",
        &format!(
            "{{\"migrated_v2\":true,\"replayed\":{},\"rollback_revoked_refused\":true,\"evidence_roots\":{}}}",
            r_dup.replayed_idempotent,
            r_rb.retained_evidence_roots.len(),
        ),
    );
    Ok(())
}

#[test]
fn doc028_cancellation_cutpoints_torn_tail_and_crash_restart_recovery() -> Test {
    let dir = TempDir::new("crash_cancel")?;
    let auth = full_authority(CompatibilityAccessLevel::Owner);
    let cert1 = sample_cert("cert:crash:gen1", false);
    let mut cert2 = sample_cert("cert:crash:gen2", false);
    cert2.tuple.firmware_version = "4.52.18.02".to_owned();
    cert2.tuple.firmware_generation = "gen:fw:4.52.18.02".to_owned();

    {
        let mut store = CompatibilityStore::open_or_init(&dir.0)?;
        let mut b = CompatibilityBudget::nominal(200);
        let _ = store.register_certificate(
            &cert1,
            &auth,
            "idem:c1",
            Some(0),
            BASE_NS + DAY_NS,
            &mut b,
        )?;
        let obs = sample_observation(sample_wyze_tuple(), BASE_NS + DAY_NS);
        let _ =
            store.evaluate_and_record("cert:crash:gen1", &obs, &auth, "idem:e1", None, &mut b)?;

        let mut b_cancel_pre = CompatibilityBudget::nominal(200);
        b_cancel_pre.cancelled = true;
        b_cancel_pre.cancel_stage = Some(CompatibilityCancelStage::BeforeJournalAppend);
        let err_pre = store
            .register_certificate(
                &cert2,
                &auth,
                "idem:c2:pre",
                None,
                BASE_NS + DAY_NS,
                &mut b_cancel_pre,
            )
            .err()
            .ok_or("expected cancellation before journal append")?;
        assert_eq!(err_pre.error_id, ERR_COMPAT_CANCELLED);
        assert!(!err_pre.effect_started);
        assert_eq!(store.root().head_sequence, 2);

        let mut b_cancel_root = CompatibilityBudget::nominal(200);
        b_cancel_root.cancelled = true;
        b_cancel_root.cancel_stage = Some(CompatibilityCancelStage::BeforeRootPublish);
        let err_root = store
            .register_certificate(
                &cert2,
                &auth,
                "idem:c2:root",
                None,
                BASE_NS + DAY_NS,
                &mut b_cancel_root,
            )
            .err()
            .ok_or("expected cancellation before root publish")?;
        assert_eq!(err_root.error_id, ERR_COMPAT_CANCELLED);
        assert!(err_root.effect_started);
    }

    let journal_path = dir.0.join("compat/journal.fssj");
    let mut jf = OpenOptions::new().append(true).open(&journal_path)?;
    jf.write_all(&[0x00, 0x00, 0x00, 0x42, b'{', b'"', b't', b'o', b'r', b'n'])?;
    drop(jf);
    fs::write(dir.0.join("compat/ROOT.tmp"), b"partial-root")?;

    assert_eq!(
        CompatibilityStore::open_read_only(&dir.0)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_STORE_CORRUPT)
    );

    let mut b_rec = CompatibilityBudget::nominal(200);
    let report = CompatibilityStore::recover(&dir.0, &auth, &mut b_rec)?;
    assert_eq!(report.torn_tail_bytes_quarantined, 10);
    assert_eq!(report.orphaned_tmp_files_removed, 1);
    assert!(report.rebuilt_unflipped_root);
    assert_eq!(report.head_sequence, 3);
    assert_eq!(report.incarnation_fence, 2);
    assert_eq!(report.preserved_evidence_root_count, 2);

    let ro = CompatibilityStore::open_read_only(&dir.0)?;
    assert_eq!(ro.root().head_sequence, 3);
    assert_eq!(ro.root().incarnation_fence, 2);
    assert!(ro.get_entry("cert:crash:gen2").is_some());
    assert_eq!(ro.root().retained_evidence_roots.len(), 2);

    emit_caplog(
        "doc_028_adapter_compatibility",
        "doc028_cancellation_cutpoints_torn_tail_and_crash_restart_recovery",
        &cert2.canonical_digest().to_text(),
        &report.store_root_digest.to_text(),
        &ro.root().head_event_digest.to_text(),
        "{\"torn_bytes\":10,\"tmp_removed\":1,\"rebuilt_seq\":3,\"fence\":2,\"evidence_roots\":2}",
        &format!(
            "{{\"torn_bytes\":{},\"tmp_removed\":{},\"rebuilt_seq\":{},\"fence\":{},\"evidence_roots\":{}}}",
            report.torn_tail_bytes_quarantined,
            report.orphaned_tmp_files_removed,
            report.head_sequence,
            report.incarnation_fence,
            report.preserved_evidence_root_count,
        ),
    );
    Ok(())
}
