#![forbid(unsafe_code)]
//! Canonical `fss site check-rights` CLI E2E contract tests for `VIT-010` (`fss-vit-je36t.10`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_core::json_input::parse as parse_json;
use fss_reference::site::ed25519::ed25519_public_key;
use fss_reference::site::rights_lease::{
    CONSTRAINT_CROSS_TENANT_FORBIDDEN, CONSTRAINT_D4_PENDING_F9, FootageRightsVerdictLease,
    FootageRightsVerdictLeasePayload, IdentityLinkageScope, RIGHTS_KEYRING_SCHEMA,
    RIGHTS_VERDICT_LEASE_SCHEMA, RightsUseContext, RightsVerdictStatus, encode_lower_hex,
};
use fss_reference::site::{SiteManifest, parse_manifest};

type Test = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(1);

const BASE_NOW_NS: u64 = 1_760_000_000_000_000_000;
const ISSUED_NS: u64 = 1_759_900_000_000_000_000;
const EXPIRES_NS: u64 = 1_760_500_000_000_000_000;

const SIGNING_SEED_PRIMARY: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const KEY_ID_PRIMARY: &str = "fldt:key:prod-2026-q4";

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-vit010-cli-{label}-{}-{id}",
            std::process::id()
        ));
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
    scenario: &str,
    step: &str,
    input_digest: &str,
    output_digest: &str,
    evidence_digest: &str,
    expected: &str,
    observed: &str,
) {
    println!(
        "CAPLOG {{\"scenario\":\"{scenario}\",\"step\":\"{step}\",\"operation_id\":\"fss.site.check_rights\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

fn path_str(p: &Path) -> Result<&str, Box<dyn std::error::Error>> {
    p.to_str().ok_or_else(|| "non-UTF8 temp path".into())
}

fn manifest_json() -> String {
    concat!(
        "{",
        "\"schema\":\"fss.site_camera_manifest.v1\",",
        "\"site_id\":\"site:rustys-upper-state\",",
        "\"generation\":3,",
        "\"network_route\":\"vpn\",",
        "\"sources\":[",
        "{",
        "\"source_id\":\"cam:register-01\",",
        "\"generation\":2,",
        "\"kind\":\"rtsp\",",
        "\"peer\":\"10.44.0.11:554\",",
        "\"authority\":\"10.44.0.11:554\",",
        "\"presentation\":\"/h264Preview_01_main\",",
        "\"control_root\":\"/h264Preview_01_main\",",
        "\"onvif_service_path\":null,",
        "\"unifi_camera_id\":null,",
        "\"stream_role\":\"main\",",
        "\"authentication\":null,",
        "\"retention_class\":\"site-policy:register-14d\",",
        "\"rights_verdict_ref\":\"fldt:verdict:rustys-register-01\",",
        "\"zones\":[{\"zone_id\":\"zone:pos-terminal-1\",\"kind\":\"payment_terminal\",\"vertices\":[[100000,100000],[500000,100000],[500000,500000]]}],",
        "\"payment_masks\":[{\"x\":100000,\"y\":200000,\"width\":400000,\"height\":300000}],",
        "\"max_connections\":1,",
        "\"owner_authorized\":true,",
        "\"plaintext\":true,",
        "\"retain_originals\":true",
        "},",
        "{",
        "\"source_id\":\"cam:dining-02\",",
        "\"generation\":1,",
        "\"kind\":\"rtsp\",",
        "\"peer\":\"10.44.0.12:554\",",
        "\"authority\":\"10.44.0.12:554\",",
        "\"presentation\":\"/h264Preview_02_main\",",
        "\"control_root\":\"/h264Preview_02_main\",",
        "\"onvif_service_path\":null,",
        "\"unifi_camera_id\":null,",
        "\"stream_role\":\"main\",",
        "\"authentication\":null,",
        "\"retention_class\":\"site-policy:dining-7d\",",
        "\"rights_verdict_ref\":\"fldt:verdict:rustys-dining-02\",",
        "\"zones\":[{\"zone_id\":\"zone:dining-queue\",\"kind\":\"queue\",\"vertices\":[[50000,50000],[900000,50000],[900000,900000]]}],",
        "\"payment_masks\":[],",
        "\"max_connections\":1,",
        "\"owner_authorized\":true,",
        "\"plaintext\":true,",
        "\"retain_originals\":true",
        "}",
        "]",
        "}"
    )
    .to_owned()
}

fn keyring_json() -> String {
    let pk = ed25519_public_key(&SIGNING_SEED_PRIMARY);
    format!(
        "{{\"schema\":\"{RIGHTS_KEYRING_SCHEMA}\",\"keys\":[{{\"key_id\":\"{KEY_ID_PRIMARY}\",\"algorithm\":\"ed25519\",\"public_key_hex\":\"{}\"}}]}}",
        encode_lower_hex(&pk),
    )
}

fn sign_lease(
    manifest: &SiteManifest,
    source_idx: usize,
    use_context: RightsUseContext,
    verdict: RightsVerdictStatus,
    linkage_scope: IdentityLinkageScope,
    cited_constraints: Vec<&str>,
) -> Result<FootageRightsVerdictLease, Box<dyn std::error::Error>> {
    let src = &manifest.sources[source_idx];
    let payload = FootageRightsVerdictLeasePayload {
        lease_id: format!("fldt:lease:{}:{}", src.source_id, use_context.as_str()),
        tenant_id: "tenant:rustys-hospitality".to_owned(),
        site_id: manifest.site_id.clone(),
        source_id: src.source_id.clone(),
        manifest_digest: manifest.digest()?,
        source_generation: src.generation,
        rights_verdict_ref: src.rights_verdict_ref.clone(),
        profile_id: "fldt:profile:rustys-ca-2026-rev02".to_owned(),
        policy_epoch: 17,
        decision_key: format!("dec:rustys:ep17:{}:{}", src.source_id, use_context.as_str()),
        use_context,
        linkage_scope,
        verdict,
        cited_constraints: cited_constraints.into_iter().map(str::to_owned).collect(),
        required_notice_attested: true,
        excluded_zones: Vec::new(),
        max_retention_secs: Some(14 * 24 * 3600),
        issued_at_unix_ns: ISSUED_NS,
        expires_at_unix_ns: EXPIRES_NS,
        signing_key_id: KEY_ID_PRIMARY.to_owned(),
    };
    Ok(payload.sign_ed25519(&SIGNING_SEED_PRIMARY)?)
}

fn render_leases_json(leases: &[FootageRightsVerdictLease]) -> String {
    let items: Vec<String> = leases
        .iter()
        .map(|l| {
            let p = &l.payload;
            let cited: Vec<String> = p
                .cited_constraints
                .iter()
                .map(|c| format!("\"{c}\""))
                .collect();
            let excluded: Vec<String> = p
                .excluded_zones
                .iter()
                .map(|z| format!("\"{z}\""))
                .collect();
            let retention = match p.max_retention_secs {
                Some(s) => s.to_string(),
                None => "null".to_owned(),
            };
            format!(
                concat!(
                    "{{\"schema\":\"{}\",\"lease_id\":\"{}\",\"tenant_id\":\"{}\",",
                    "\"site_id\":\"{}\",\"source_id\":\"{}\",\"manifest_digest\":\"{}\",",
                    "\"source_generation\":{},\"rights_verdict_ref\":\"{}\",\"profile_id\":\"{}\",",
                    "\"policy_epoch\":{},\"decision_key\":\"{}\",\"use_context\":\"{}\",",
                    "\"linkage_scope\":\"{}\",\"verdict\":\"{}\",\"cited_constraints\":[{}],",
                    "\"required_notice_attested\":{},\"excluded_zones\":[{}],",
                    "\"max_retention_secs\":{},\"issued_at_unix_ns\":{},\"expires_at_unix_ns\":{},",
                    "\"signing_key_id\":\"{}\",\"signature_ed25519_hex\":\"{}\"}}"
                ),
                RIGHTS_VERDICT_LEASE_SCHEMA,
                p.lease_id,
                p.tenant_id,
                p.site_id,
                p.source_id,
                p.manifest_digest.to_text(),
                p.source_generation,
                p.rights_verdict_ref,
                p.profile_id,
                p.policy_epoch,
                p.decision_key,
                p.use_context.as_str(),
                p.linkage_scope.as_str(),
                p.verdict.as_str(),
                cited.join(","),
                p.required_notice_attested,
                excluded.join(","),
                retention,
                p.issued_at_unix_ns,
                p.expires_at_unix_ns,
                p.signing_key_id,
                encode_lower_hex(&l.signature_ed25519),
            )
        })
        .collect();
    format!("[{}]", items.join(","))
}

#[test]
fn vit010_cli_check_rights_admits_signed_leases_binds_evidence_and_selects_subset() -> Test {
    let dir = TempDir::new("admit")?;
    let m_path = dir.path().join("manifest.json");
    let k_path = dir.path().join("keyring.json");
    let l_path = dir.path().join("leases.json");

    let m_raw = manifest_json();
    let manifest = parse_manifest(m_raw.as_bytes())?;
    fs::write(&m_path, &m_raw)?;
    fs::write(&k_path, keyring_json())?;

    let mut leases = Vec::new();
    for src_idx in 0..manifest.sources.len() {
        for &ctx in &[
            RightsUseContext::Collect,
            RightsUseContext::Persist,
            RightsUseContext::IdentityBearingAnalytics,
        ] {
            leases.push(sign_lease(
                &manifest,
                src_idx,
                ctx,
                RightsVerdictStatus::Allowed,
                IdentityLinkageScope::SingleSite,
                vec![],
            )?);
        }
    }
    let leases_raw = render_leases_json(&leases);
    fs::write(&l_path, &leases_raw)?;

    let ev_digest = ContentDigest::sha256(b"fss:evidence:event:rustys-001");
    let ev_text = ev_digest.to_text();
    let now_str = BASE_NOW_NS.to_string();

    let out = Command::new(fss_bin())
        .args([
            "site",
            "check-rights",
            "--json",
            "--manifest",
            path_str(&m_path)?,
            "--leases",
            path_str(&l_path)?,
            "--keyring",
            path_str(&k_path)?,
            "--now-unix-ns",
            &now_str,
            "--context",
            "collect",
            "--context",
            "identity_bearing_analytics",
            "--evidence-digest",
            &ev_text,
        ])
        .output()?;
    assert!(
        out.status.success(),
        "expected exit 0, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    let doc = parse_json(&stdout)?;
    let obj = doc.object().ok_or("expected JSON object")?;
    assert_eq!(
        obj.get("schema").and_then(|v| v.text()),
        Some("fss.site_rights_admission.v1")
    );
    assert_eq!(obj.get("status").and_then(|v| v.text()), Some("admitted"));
    assert_eq!(
        obj.get("rights_verdict_verified").and_then(|v| v.boolean()),
        Some(true)
    );
    assert_eq!(
        obj.get("grants_unverified_contexts")
            .and_then(|v| v.boolean()),
        Some(false)
    );
    assert_eq!(
        obj.get("grants_capture_authority")
            .and_then(|v| v.boolean()),
        Some(false)
    );
    assert_eq!(
        obj.get("admitted_grants")
            .and_then(|v| v.array())
            .map(|a| a.len()),
        Some(4)
    );
    assert_eq!(
        obj.get("bound_evidence")
            .and_then(|v| v.array())
            .map(|a| a.len()),
        Some(4)
    );

    // Explicit --source subset checks only the selected source.
    let sub_out = Command::new(fss_bin())
        .args([
            "site",
            "check-rights",
            "--json",
            "--manifest",
            path_str(&m_path)?,
            "--leases",
            path_str(&l_path)?,
            "--keyring",
            path_str(&k_path)?,
            "--now-unix-ns",
            &now_str,
            "--context",
            "collect",
            "--source",
            "cam:dining-02",
        ])
        .output()?;
    assert!(sub_out.status.success());
    let sub_doc = parse_json(&String::from_utf8(sub_out.stdout)?)?;
    assert_eq!(
        sub_doc
            .object()
            .and_then(|o| o.get("admitted_grants"))
            .and_then(|v| v.array())
            .map(|a| a.len()),
        Some(1)
    );

    let out_digest = ContentDigest::sha256(stdout.as_bytes()).to_text();
    emit_caplog(
        "cli_admit_and_bind",
        "vit010_cli_check_rights_admits_signed_leases_binds_evidence_and_selects_subset",
        &manifest.digest()?.to_text(),
        &out_digest,
        &ev_text,
        "{\"exit\":0,\"admitted_grants\":4,\"bound_evidence\":4}",
        "{\"exit\":0,\"admitted_grants\":4,\"bound_evidence\":4}",
    );
    Ok(())
}

#[test]
fn vit010_cli_check_rights_refuses_missing_forbidden_unresolved_d4_cross_tenant_expired_and_bad_sig()
-> Test {
    let dir = TempDir::new("refuse")?;
    let m_path = dir.path().join("manifest.json");
    let k_path = dir.path().join("keyring.json");
    let m_raw = manifest_json();
    let manifest = parse_manifest(m_raw.as_bytes())?;
    fs::write(&m_path, &m_raw)?;
    fs::write(&k_path, keyring_json())?;
    let now_str = BASE_NOW_NS.to_string();

    let run_check =
        |leases_file: &Path, ctx: &str, now: &str| -> Result<String, Box<dyn std::error::Error>> {
            let out = Command::new(fss_bin())
                .args([
                    "site",
                    "check-rights",
                    "--json",
                    "--manifest",
                    path_str(&m_path)?,
                    "--leases",
                    path_str(leases_file)?,
                    "--keyring",
                    path_str(&k_path)?,
                    "--now-unix-ns",
                    now,
                    "--context",
                    ctx,
                    "--source",
                    "cam:register-01",
                ])
                .output()?;
            assert!(!out.status.success(), "expected refusal for {ctx}");
            Ok(format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ))
        };

    // 1. Default-deny on empty leases array.
    let empty_path = dir.path().join("empty.json");
    fs::write(&empty_path, "[]")?;
    let txt_miss = run_check(&empty_path, "audio", &now_str)?;
    assert!(
        txt_miss.contains("ERR-SITE-RIGHTS-MISSING-LEASE-001"),
        "{txt_miss}"
    );

    // 2. Forbidden verdict cites exact policy constraint in both reason & cited_constraints array.
    let forbid = sign_lease(
        &manifest,
        0,
        RightsUseContext::Audio,
        RightsVerdictStatus::Forbidden,
        IdentityLinkageScope::SingleSite,
        vec!["statute:two-party-consent"],
    )?;
    let forbid_path = dir.path().join("forbid.json");
    fs::write(&forbid_path, render_leases_json(&[forbid]))?;
    let txt_forbid = run_check(&forbid_path, "audio", &now_str)?;
    assert!(
        txt_forbid.contains("ERR-SITE-RIGHTS-VERDICT-FORBIDDEN-001"),
        "{txt_forbid}"
    );
    assert!(
        txt_forbid.contains("statute:two-party-consent"),
        "{txt_forbid}"
    );

    // 3. Unresolved verdict fails closed naming unresolved constraint.
    let unres = sign_lease(
        &manifest,
        0,
        RightsUseContext::Disclosure,
        RightsVerdictStatus::Unresolved,
        IdentityLinkageScope::SingleSite,
        vec!["fact:counsel-review-open"],
    )?;
    let unres_path = dir.path().join("unres.json");
    fs::write(&unres_path, render_leases_json(&[unres]))?;
    let txt_unres = run_check(&unres_path, "disclosure", &now_str)?;
    assert!(
        txt_unres.contains("ERR-SITE-RIGHTS-VERDICT-UNRESOLVED-001"),
        "{txt_unres}"
    );
    assert!(
        txt_unres.contains("fact:counsel-review-open"),
        "{txt_unres}"
    );

    // 4. Plan Decision D4: cross_property_same_tenant stays fail-closed pending F9.
    let d4 = sign_lease(
        &manifest,
        0,
        RightsUseContext::IdentityBearingAnalytics,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::CrossPropertySameTenant,
        vec![],
    )?;
    let d4_path = dir.path().join("d4.json");
    fs::write(&d4_path, render_leases_json(&[d4]))?;
    let txt_d4 = run_check(&d4_path, "identity_bearing_analytics", &now_str)?;
    assert!(
        txt_d4.contains("ERR-SITE-RIGHTS-CROSS-PROPERTY-PENDING-F9-001"),
        "{txt_d4}"
    );
    assert!(txt_d4.contains(CONSTRAINT_D4_PENDING_F9), "{txt_d4}");

    // 5. Cross-tenant unconditionally forbidden.
    let ct = sign_lease(
        &manifest,
        0,
        RightsUseContext::IdentityBearingAnalytics,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::CrossTenant,
        vec![],
    )?;
    let ct_path = dir.path().join("ct.json");
    fs::write(&ct_path, render_leases_json(&[ct]))?;
    let txt_ct = run_check(&ct_path, "identity_bearing_analytics", &now_str)?;
    assert!(
        txt_ct.contains("ERR-SITE-RIGHTS-CROSS-TENANT-FORBIDDEN-001"),
        "{txt_ct}"
    );
    assert!(
        txt_ct.contains(CONSTRAINT_CROSS_TENANT_FORBIDDEN),
        "{txt_ct}"
    );

    // 6. Expired lease refused.
    let good = sign_lease(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?;
    let good_path = dir.path().join("good.json");
    fs::write(&good_path, render_leases_json(std::slice::from_ref(&good)))?;
    let txt_exp = run_check(&good_path, "collect", &EXPIRES_NS.to_string())?;
    assert!(txt_exp.contains("ERR-SITE-RIGHTS-EXPIRED-001"), "{txt_exp}");

    // 7. Tampered signature refused.
    let mut bad_sig = good;
    bad_sig.signature_ed25519[0] ^= 0xff;
    let bad_sig_path = dir.path().join("bad_sig.json");
    fs::write(&bad_sig_path, render_leases_json(&[bad_sig]))?;
    let txt_sig = run_check(&bad_sig_path, "collect", &now_str)?;
    assert!(
        txt_sig.contains("ERR-SITE-RIGHTS-INVALID-SIGNATURE-001"),
        "{txt_sig}"
    );

    emit_caplog(
        "cli_refusal_matrix",
        "vit010_cli_check_rights_refuses_missing_forbidden_unresolved_d4_cross_tenant_expired_and_bad_sig",
        &manifest.digest()?.to_text(),
        &ContentDigest::sha256(txt_sig.as_bytes()).to_text(),
        "none",
        "{\"refusals\":7}",
        "{\"refusals\":7}",
    );
    Ok(())
}

#[test]
fn vit010_cli_check_rights_never_echoes_secrets_credentials_pans_or_raw_media_in_diagnostics()
-> Test {
    let dir = TempDir::new("hygiene")?;
    let m_path = dir.path().join("manifest.json");
    let k_path = dir.path().join("keyring.json");
    let m_raw = manifest_json();
    let manifest = parse_manifest(m_raw.as_bytes())?;
    fs::write(&m_path, &m_raw)?;
    fs::write(&k_path, keyring_json())?;
    let now_str = BASE_NOW_NS.to_string();

    let good = sign_lease(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        IdentityLinkageScope::SingleSite,
        vec![],
    )?;
    let base_json = render_leases_json(&[good]);

    let pan_canary = "4111-1111-1111-1111";
    let cred_canary = "secret_rtsp_pw_9944";
    let media_canary = "RAW_H264_NAL_CANARY_BYTES";

    // 1. Credentialed RTSP URI inside profile_id -> refused with zero echo.
    let cred_path = dir.path().join("cred.json");
    fs::write(
        &cred_path,
        base_json.replace(
            "fldt:profile:rustys-ca-2026-rev02",
            &format!("rtsp://admin:{cred_canary}@10.44.0.11/main"),
        ),
    )?;
    let out_cred = Command::new(fss_bin())
        .args([
            "site",
            "check-rights",
            "--json",
            "--manifest",
            path_str(&m_path)?,
            "--leases",
            path_str(&cred_path)?,
            "--keyring",
            path_str(&k_path)?,
            "--now-unix-ns",
            &now_str,
            "--context",
            "collect",
        ])
        .output()?;
    assert!(!out_cred.status.success());
    let comb_cred = format!(
        "{}{}",
        String::from_utf8_lossy(&out_cred.stdout),
        String::from_utf8_lossy(&out_cred.stderr)
    );
    assert!(
        comb_cred.contains("ERR-SITE-RIGHTS-SENSITIVE-001"),
        "{comb_cred}"
    );
    assert!(
        !comb_cred.contains(cred_canary),
        "credential leaked: {comb_cred}"
    );

    // 2. PAN inside decision_key -> refused with zero echo.
    let pan_path = dir.path().join("pan.json");
    fs::write(
        &pan_path,
        base_json.replace("dec:rustys:ep17:cam:register-01:collect", pan_canary),
    )?;
    let out_pan = Command::new(fss_bin())
        .args([
            "site",
            "check-rights",
            "--json",
            "--manifest",
            path_str(&m_path)?,
            "--leases",
            path_str(&pan_path)?,
            "--keyring",
            path_str(&k_path)?,
            "--now-unix-ns",
            &now_str,
            "--context",
            "collect",
        ])
        .output()?;
    assert!(!out_pan.status.success());
    let comb_pan = format!(
        "{}{}",
        String::from_utf8_lossy(&out_pan.stdout),
        String::from_utf8_lossy(&out_pan.stderr)
    );
    assert!(
        comb_pan.contains("ERR-SITE-RIGHTS-SENSITIVE-001"),
        "{comb_pan}"
    );
    assert!(!comb_pan.contains("4111"), "PAN leaked: {comb_pan}");

    // 3. Raw media bytes injected via unknown field -> refused with zero echo.
    let media_path = dir.path().join("media.json");
    fs::write(
        &media_path,
        base_json.replace(
            "\"verdict\":",
            &format!("\"raw_media_bytes\":\"{media_canary}\",\"verdict\":"),
        ),
    )?;
    let out_media = Command::new(fss_bin())
        .args([
            "site",
            "check-rights",
            "--json",
            "--manifest",
            path_str(&m_path)?,
            "--leases",
            path_str(&media_path)?,
            "--keyring",
            path_str(&k_path)?,
            "--now-unix-ns",
            &now_str,
            "--context",
            "collect",
        ])
        .output()?;
    assert!(!out_media.status.success());
    let comb_media = format!(
        "{}{}",
        String::from_utf8_lossy(&out_media.stdout),
        String::from_utf8_lossy(&out_media.stderr)
    );
    assert!(
        comb_media.contains("ERR-SITE-RIGHTS-SCHEMA-001"),
        "{comb_media}"
    );
    assert!(
        !comb_media.contains(media_canary),
        "raw media leaked: {comb_media}"
    );

    // 4. Secret passed as invalid CLI flag value -> never echoed in CLI error.
    let out_cli = Command::new(fss_bin())
        .args([
            "site",
            "check-rights",
            "--json",
            "--manifest",
            path_str(&m_path)?,
            "--leases",
            path_str(&cred_path)?,
            "--keyring",
            path_str(&k_path)?,
            "--now-unix-ns",
            &now_str,
            "--context",
            &format!("rtsp://admin:{cred_canary}@10.44.0.11/main"),
        ])
        .output()?;
    assert!(!out_cli.status.success());
    let comb_cli = format!(
        "{}{}",
        String::from_utf8_lossy(&out_cli.stdout),
        String::from_utf8_lossy(&out_cli.stderr)
    );
    assert!(
        !comb_cli.contains(cred_canary),
        "CLI option leaked secret: {comb_cli}"
    );

    emit_caplog(
        "cli_hygiene_no_leaks",
        "vit010_cli_check_rights_never_echoes_secrets_credentials_pans_or_raw_media_in_diagnostics",
        &manifest.digest()?.to_text(),
        &ContentDigest::sha256(comb_media.as_bytes()).to_text(),
        "none",
        "{\"cred_leaks\":0,\"pan_leaks\":0,\"media_leaks\":0}",
        "{\"cred_leaks\":0,\"pan_leaks\":0,\"media_leaks\":0}",
    );
    Ok(())
}
