#![forbid(unsafe_code)]
//! Deterministic unit, property, repeatability, and adversarial tamper verification suite
//! for North Star Scenario `NS-4` (`fss-x4a.5.58.4`):
//! Prove exact-tuple firmware drift fails closed or enters declared degraded mode.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_reference::adapter_compatibility::{
    ADAPTER_COMPAT_CERT_SCHEMA_V2, AdapterCompatibilityCertificate, CAP_COMPAT_EVALUATE,
    CertificateFormatVersion, CertificateStatus, CompatibilityAccessLevel, CompatibilityAuthority,
    CompatibilityBudget, CompatibilityLifecycleState, ERR_COMPAT_BUDGET_EXHAUSTED,
    ERR_COMPAT_EXPIRED, ERR_COMPAT_INPUT, ERR_COMPAT_SENSITIVE, ERR_COMPAT_STALE_GENERATION,
    ERR_COMPAT_STORE_CORRUPT, ExactCompatibilityTuple, ObservedDeviceTuple,
    REGISTERED_ADAPTER_REGISTRY_GENERATION, ValidityInterval, evaluate_exact_tuple,
    parse_certificate_json,
};
use fss_reference::ns_4_exact_tuple_drift::{
    NS_4_EXPECTED_STEP_COUNT, NS_4_REQUIRED_STEP_IDS, NS_4_SCENARIO_ID, Ns4ClaimImpactClass,
    Ns4RunConfig, evaluate_ns4_claim_impact, run_and_publish_ns4_proof_bundle,
    verify_ns4_proof_bundle,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASE_NS: u64 = 1_750_000_000_000_000_000;
const DAY_NS: u64 = 24 * 60 * 60 * 1_000_000_000;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fss-ns4-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn emit_caplog(
    step: &str,
    input_digest: &str,
    output_digest: &str,
    evidence_digest: &str,
    expected: &str,
    observed: &str,
) {
    println!(
        "CAPLOG {{\"scenario\":\"ns_4_exact_tuple_firmware_drift\",\"step\":\"{step}\",\"operation_id\":\"fss.ns4.reference\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn base_tuple() -> ExactCompatibilityTuple {
    ExactCompatibilityTuple {
        adapter_id: "ADP-WYZE-V4-LAB-001".to_owned(),
        device_manufacturer: "Wyze".to_owned(),
        device_model: "HL_CAM4".to_owned(),
        hardware_revision: "rev-a".to_owned(),
        device_generation: "gen:device:wyze-hl-cam4:1".to_owned(),
        firmware_version: "4.52.17.26".to_owned(),
        firmware_generation: "gen:fw:4.52.17.26".to_owned(),
        account_generation: Some("gen:acct:owner-ns4-usw-1".to_owned()),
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

#[test]
fn ns4_property_every_single_tuple_field_change_triggers_quarantine_and_digest_change() -> Test {
    let base = base_tuple();
    let base_digest = base.canonical_digest();
    let basis = ContentDigest::sha256(b"fss.contract_basis.reference.v1");

    let mut caps = BTreeSet::new();
    caps.insert("streaming".to_owned());
    caps.insert("telemetry".to_owned());
    let mut invs = BTreeSet::new();
    invs.insert("firmware_change".to_owned());

    let cert = AdapterCompatibilityCertificate {
        format_version: CertificateFormatVersion::V2,
        certificate_id: "cert:ns4:prop:strict".to_owned(),
        tuple: base.clone(),
        capabilities: caps,
        limitations: vec!["exact tuple only".to_owned()],
        fixture_root: ContentDigest::sha256(b"fix:ns4:prop"),
        live_evidence_root: Some(ContentDigest::sha256(b"live:ns4:prop")),
        qualification_receipt_root: ContentDigest::sha256(b"qual:ns4:prop"),
        contract_basis_digest: basis,
        valid_from: ValidityInterval {
            earliest_ns: BASE_NS,
            latest_ns: BASE_NS + 1_000,
            clock_basis: "utc_ntp_bounded".to_owned(),
            uncertainty_reason: None,
        },
        valid_until_ns: BASE_NS + 30 * DAY_NS,
        invalidators: invs,
        status: CertificateStatus::Qualified,
        degraded_mode_policy: None,
        supersedes_certificate_id: None,
    };

    let mut auth_caps = BTreeSet::new();
    auth_caps.insert(CAP_COMPAT_EVALUATE.to_owned());
    let auth = CompatibilityAuthority {
        principal_id: "principal:owner-prop".to_owned(),
        capabilities: auth_caps,
        access_level: CompatibilityAccessLevel::Owner,
        authority_anchor: ContentDigest::sha256(b"anchor:prop"),
        expected_contract_basis: basis,
        expected_policy_generation: "gen:fss1:policy-v1".to_owned(),
    };

    // Mutate EVERY SINGLE ONE of the 20 exact-tuple fields independently -> EVERY ONE must change
    // the tuple digest AND fail closed into Quarantined with zero allowed capabilities!
    type Mutator = (&'static str, fn(&mut ExactCompatibilityTuple));
    let mutators: &[Mutator] = &[
        ("adapter_id", |t| {
            t.adapter_id = "ADP-AOSU-P1MAX-LAB-001".to_owned()
        }),
        ("device_manufacturer", |t| {
            t.device_manufacturer = "WyzeLabs".to_owned()
        }),
        ("device_model", |t| {
            t.device_model = "HL_CAM4_PRO".to_owned()
        }),
        ("hardware_revision", |t| {
            t.hardware_revision = "rev-b".to_owned()
        }),
        ("device_generation", |t| {
            t.device_generation = "gen:device:wyze-hl-cam4:2".to_owned()
        }),
        ("firmware_version", |t| {
            t.firmware_version = "4.52.17.27".to_owned()
        }),
        ("firmware_generation", |t| {
            t.firmware_generation = "gen:fw:4.52.17.27".to_owned()
        }),
        ("account_generation", |t| {
            t.account_generation = Some("gen:acct:owner-ns4-usw-2".to_owned())
        }),
        ("region", |t| t.region = "us-east".to_owned()),
        ("application_version", |t| {
            t.application_version = Some("Wyze-3.1.1".to_owned())
        }),
        ("app_generation", |t| {
            t.app_generation = Some("gen:app:wyze-3.1.1".to_owned())
        }),
        ("platform", |t| {
            t.platform = "aarch64-unknown-linux-gnu".to_owned()
        }),
        ("protocol_profile", |t| {
            t.protocol_profile = "tutk-iotc:new;0xcc52;gate-090".to_owned()
        }),
        ("adapter_generation", |t| {
            t.adapter_generation = "gen:fss1:adapters-v5".to_owned()
        }),
        ("policy_generation", |t| {
            t.policy_generation = "gen:fss1:policy-v2".to_owned()
        }),
        ("evidence_generation", |t| {
            t.evidence_generation = "gen:fss1:evidence-v2".to_owned()
        }),
        ("auth_mode", |t| t.auth_mode = "x25519-aes256gcm".to_owned()),
        ("crop_geometry", |t| {
            t.crop_geometry = "2560x1440:crop=4,4,2552,1432".to_owned()
        }),
        ("timestamp_profile", |t| {
            t.timestamp_profile = "device-ms-jitter<=100ms".to_owned()
        }),
        ("stream_format", |t| {
            t.stream_format = "h264:main:yuv420p:15fps".to_owned()
        }),
    ];

    let mut distinct_digests = BTreeSet::new();
    distinct_digests.insert(base_digest.to_text());

    for &(dim, mutate) in mutators {
        let mut mutated = base.clone();
        mutate(&mut mutated);
        let d = mutated.canonical_digest();
        assert_ne!(d, base_digest, "mutating {dim} did not change tuple digest");
        distinct_digests.insert(d.to_text());

        let obs = ObservedDeviceTuple {
            tuple: mutated,
            observed_at_ns: BASE_NS + DAY_NS,
            clock_uncertainty_ns: 5_000_000,
            clock_basis: "utc_ntp_bounded".to_owned(),
            ambiguous_version_reported: false,
            credential_revoked: false,
            observed_contract_basis_digest: basis,
            cached_certificate_digest: None,
            reconnect_generation: None,
            retained_evidence_roots: vec![ContentDigest::sha256(b"ev:prop:1")],
        };
        let mut b = CompatibilityBudget::nominal(100);
        let rec = evaluate_exact_tuple(&cert, &obs, &auth, &mut b)?;
        assert_eq!(
            rec.lifecycle_state,
            CompatibilityLifecycleState::Quarantined,
            "single-field drift on {dim} did not quarantine"
        );
        assert!(
            rec.allowed_capabilities.is_empty(),
            "single-field drift on {dim} leaked capabilities"
        );
        assert!(
            rec.contradictions.iter().any(|m| m.dimension == dim),
            "single-field drift on {dim} missing from contradictions"
        );
        let (ci, _) = evaluate_ns4_claim_impact(&rec, &cert.capabilities, false, false, &[]);
        assert_eq!(ci, Ns4ClaimImpactClass::RefusedProhibitedPromotion);
    }
    assert_eq!(distinct_digests.len(), mutators.len() + 1);

    // Wildcards, moving aliases, and unknown JSON fields all fail closed.
    for bad in [
        "*",
        "all",
        "any",
        "universal",
        "latest",
        "nightly",
        "auto",
        "head",
        "current",
    ] {
        let mut t = base.clone();
        t.firmware_version = bad.to_owned();
        assert_eq!(
            t.validate().err().map(|e| e.error_id),
            Some(ERR_COMPAT_INPUT)
        );
    }
    let unknown_field =
        format!("{{\"schema\":\"{ADAPTER_COMPAT_CERT_SCHEMA_V2}\",\"rogueField\":\"x\"}}");
    assert_eq!(
        parse_certificate_json(&unknown_field)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_INPUT)
    );

    emit_caplog(
        "ns4_property_every_single_tuple_field_change_triggers_quarantine_and_digest_change",
        &base_digest.to_text(),
        &cert.canonical_digest().to_text(),
        &cert.qualification_receipt_root.to_text(),
        "{\"fields_tested\":20,\"distinct_digests\":21,\"all_quarantined\":true}",
        &format!(
            "{{\"fields_tested\":{},\"distinct_digests\":{},\"all_quarantined\":true}}",
            mutators.len(),
            distinct_digests.len(),
        ),
    );
    Ok(())
}

#[test]
fn ns4_full_18_step_matrix_deterministic_repeatability_and_standalone_verify() -> Test {
    let dir1 = TempDir::new("run1")?;
    let dir2 = TempDir::new("run2")?;
    let cfg = Ns4RunConfig::reference_default(BASE_NS + 2 * DAY_NS);

    let m1 = run_and_publish_ns4_proof_bundle(
        &dir1.path().join("work"),
        &dir1.path().join("bundle"),
        &cfg,
    )?;
    let m2 = run_and_publish_ns4_proof_bundle(
        &dir2.path().join("work"),
        &dir2.path().join("bundle"),
        &cfg,
    )?;

    assert_eq!(m1.scenario_id, NS_4_SCENARIO_ID);
    assert_eq!(m1.steps.len(), NS_4_EXPECTED_STEP_COUNT);
    assert!(m1.all_passed);
    assert_eq!(m1.orphan_obligations, 0);
    assert!(!m1.grants_effect_authority);
    assert!(!m1.promotes_brand_family_claim);
    assert!(!m1.rewrites_retained_evidence);
    for (idx, &expected_id) in NS_4_REQUIRED_STEP_IDS.iter().enumerate() {
        assert_eq!(m1.steps[idx].step_id, expected_id);
        assert!(m1.steps[idx].passed, "step {expected_id} failed");
    }

    // Byte-for-byte deterministic repeatability across independent runs with identical seed/clock!
    assert_eq!(m1.manifest_digest, m2.manifest_digest);
    assert_eq!(m1.events_jsonl_digest, m2.events_jsonl_digest);
    assert_eq!(
        fs::read_to_string(dir1.path().join("bundle/PROOF_ROOT"))?,
        fs::read_to_string(dir2.path().join("bundle/PROOF_ROOT"))?,
    );
    assert_eq!(
        fs::read_to_string(dir1.path().join("bundle/events.jsonl"))?,
        fs::read_to_string(dir2.path().join("bundle/events.jsonl"))?,
    );

    // Clean workspace lock check: zero leftover LOCK files or orphaned .tmp files!
    assert!(!dir1.path().join("work/primary_store/compat/LOCK").exists());
    assert!(
        !dir1
            .path()
            .join("work/crash_recovery_store/compat/LOCK")
            .exists()
    );

    // Standalone verifier passes cleanly.
    let verdict = verify_ns4_proof_bundle(
        &dir1.path().join("bundle"),
        cfg.now_unix_ns + 60_000_000_000,
        cfg.contract_basis_digest,
    )?;
    assert!(verdict.passed);
    assert_eq!(verdict.verified_step_count, NS_4_EXPECTED_STEP_COUNT);
    assert_eq!(verdict.verified_jsonl_lines, NS_4_EXPECTED_STEP_COUNT);
    assert_eq!(verdict.verified_artifact_count, NS_4_EXPECTED_STEP_COUNT);
    assert_eq!(verdict.preserved_evidence_root_count, 2);
    assert!(verdict.zero_sensitive_leaks);
    assert_eq!(verdict.verdict_digest, verdict.compute_digest());

    // Budget below minimum fails closed pre-mutation.
    let mut low_cfg = cfg.clone();
    low_cfg.max_work_units = 50;
    let dir_low = TempDir::new("low_budget")?;
    assert_eq!(
        run_and_publish_ns4_proof_bundle(
            &dir_low.path().join("work"),
            &dir_low.path().join("bundle"),
            &low_cfg
        )
        .err()
        .map(|e| e.error_id),
        Some(ERR_COMPAT_BUDGET_EXHAUSTED)
    );

    emit_caplog(
        "ns4_full_18_step_matrix_deterministic_repeatability_and_standalone_verify",
        &cfg.contract_basis_digest.to_text(),
        &m1.manifest_digest.to_text(),
        &verdict.verdict_digest.to_text(),
        "{\"steps\":18,\"deterministic_match\":true,\"verified\":true,\"evidence_roots\":2}",
        &format!(
            "{{\"steps\":{},\"deterministic_match\":{},\"verified\":{},\"evidence_roots\":{}}}",
            verdict.verified_step_count,
            m1.manifest_digest == m2.manifest_digest,
            verdict.passed,
            verdict.preserved_evidence_root_count,
        ),
    );
    Ok(())
}

#[test]
fn ns4_standalone_verifier_rejects_tamper_expiry_basis_drift_and_cred_injection() -> Test {
    let cfg = Ns4RunConfig::reference_default(BASE_NS + 2 * DAY_NS);

    // 1. Expired bundle fails closed.
    let d_exp = TempDir::new("exp")?;
    let b_exp = d_exp.path().join("bundle");
    let _ = run_and_publish_ns4_proof_bundle(&d_exp.path().join("work"), &b_exp, &cfg)?;
    assert_eq!(
        verify_ns4_proof_bundle(
            &b_exp,
            cfg.now_unix_ns + cfg.proof_validity_ns,
            cfg.contract_basis_digest,
        )
        .err()
        .map(|e| e.error_id),
        Some(ERR_COMPAT_EXPIRED)
    );

    // 2. Drifted ContractBasis fails closed.
    assert_eq!(
        verify_ns4_proof_bundle(
            &b_exp,
            cfg.now_unix_ns + 1_000,
            ContentDigest::sha256(b"other-contract-basis"),
        )
        .err()
        .map(|e| e.error_id),
        Some(ERR_COMPAT_STALE_GENERATION)
    );

    // 3. 1-byte artifact tamper fails closed.
    let d_art = TempDir::new("art_tamper")?;
    let b_art = d_art.path().join("bundle");
    let m = run_and_publish_ns4_proof_bundle(&d_art.path().join("work"), &b_art, &cfg)?;
    let first_art = b_art.join(&m.steps[0].artifact_rel_path);
    let mut f = OpenOptions::new().append(true).open(&first_art)?;
    f.write_all(b" ")?;
    drop(f);
    assert_eq!(
        verify_ns4_proof_bundle(&b_art, cfg.now_unix_ns + 1_000, cfg.contract_basis_digest)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_STORE_CORRUPT)
    );

    // 4. Sensitive credential injection into events.jsonl fails closed with ERR_COMPAT_SENSITIVE!
    let d_cred = TempDir::new("cred_tamper")?;
    let b_cred = d_cred.path().join("bundle");
    let _ = run_and_publish_ns4_proof_bundle(&d_cred.path().join("work"), &b_cred, &cfg)?;
    let mut ev = OpenOptions::new()
        .append(true)
        .open(b_cred.join("events.jsonl"))?;
    ev.write_all(b"{\"leak\":\"rtsp://admin:BadPass123!@10.0.0.1/live\"}\n")?;
    drop(ev);
    assert_eq!(
        verify_ns4_proof_bundle(&b_cred, cfg.now_unix_ns + 1_000, cfg.contract_basis_digest)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_SENSITIVE)
    );

    // 5. Missing PROOF_ROOT (unflipped partial publication) fails closed!
    let d_root = TempDir::new("missing_root")?;
    let b_root = d_root.path().join("bundle");
    let _ = run_and_publish_ns4_proof_bundle(&d_root.path().join("work"), &b_root, &cfg)?;
    fs::remove_file(b_root.join("PROOF_ROOT"))?;
    assert_eq!(
        verify_ns4_proof_bundle(&b_root, cfg.now_unix_ns + 1_000, cfg.contract_basis_digest)
            .err()
            .map(|e| e.error_id),
        Some(ERR_COMPAT_STORE_CORRUPT)
    );

    emit_caplog(
        "ns4_standalone_verifier_rejects_tamper_expiry_basis_drift_and_cred_injection",
        &m.manifest_digest.to_text(),
        &m.events_jsonl_digest.to_text(),
        &cfg.contract_basis_digest.to_text(),
        "{\"expired_refused\":true,\"basis_drift_refused\":true,\"artifact_tamper_refused\":true,\"cred_injection_refused\":true,\"missing_root_refused\":true}",
        "{\"expired_refused\":true,\"basis_drift_refused\":true,\"artifact_tamper_refused\":true,\"cred_injection_refused\":true,\"missing_root_refused\":true}",
    );
    Ok(())
}
