#![forbid(unsafe_code)]
//! Canonical `fss site check-retrieval` CLI E2E contract tests for `VIT-022` (`fss-vit022-recorder-retrieval-5js5o`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_core::json_input::{Value, parse as parse_json};
use fss_reference::site::ed25519::ed25519_public_key;
use fss_reference::site::payment_zone::{
    PAYMENT_ZONE_ATTESTATION_SCHEMA, PaymentSurfaceKind, SourceMaskMechanism,
};
use fss_reference::site::rights_lease::{
    FootageRightsVerdictLease, FootageRightsVerdictLeasePayload, IdentityLinkageScope,
    RIGHTS_KEYRING_SCHEMA, RIGHTS_VERDICT_LEASE_SCHEMA, RightsUseContext, RightsVerdictStatus,
    encode_lower_hex,
};
use fss_reference::site::{SiteManifest, parse_manifest};

type Test = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(1);

const BASE_NOW_NS: u64 = 1_760_000_000_000_000_000;
const ISSUED_NS: u64 = 1_759_900_000_000_000_000;
const EXPIRES_NS: u64 = 1_760_500_000_000_000_000;

const SIGNING_SEED: [u8; 32] = [0x53; 32];
const KEY_ID: &str = "fldt:key:vit022-cli-2026";

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-vit022-cli-{label}-{}-{id}",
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

fn emit_caplog(step: &str, expected: &str, observed: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn fss_bin() -> &'static str {
    env!("CARGO_BIN_EXE_fss")
}

fn manifest_json() -> String {
    concat!(
        "{",
        "\"schema\":\"fss.site_camera_manifest.v1\",",
        "\"site_id\":\"site:rustys-upper-state\",",
        "\"generation\":4,",
        "\"network_route\":\"vpn\",",
        "\"sources\":[",
        "{",
        "\"source_id\":\"nvr:register-01\",",
        "\"generation\":7,",
        "\"kind\":\"rtsp\",",
        "\"peer\":\"10.44.0.21:554\",",
        "\"authority\":\"10.44.0.21:554\",",
        "\"presentation\":\"/onvif/ch01\",",
        "\"control_root\":\"/onvif/ch01\",",
        "\"onvif_service_path\":null,",
        "\"unifi_camera_id\":null,",
        "\"stream_role\":\"main\",",
        "\"authentication\":null,",
        "\"retention_class\":\"site-policy:register-14d\",",
        "\"rights_verdict_ref\":\"fldt:verdict:rustys-nvr-reg01\",",
        "\"zones\":[{\"zone_id\":\"zone:pos-terminal-1\",\"kind\":\"payment_terminal\",\"vertices\":[[100000,100000],[500000,100000],[500000,500000]]}],",
        "\"payment_masks\":[{\"x\":100000,\"y\":200000,\"width\":400000,\"height\":300000}],",
        "\"max_connections\":1,",
        "\"owner_authorized\":true,",
        "\"plaintext\":true,",
        "\"retain_originals\":true",
        "},",
        "{",
        "\"source_id\":\"nvr:dining-02\",",
        "\"generation\":3,",
        "\"kind\":\"rtsp\",",
        "\"peer\":\"10.44.0.22:554\",",
        "\"authority\":\"10.44.0.22:554\",",
        "\"presentation\":\"/sunapi/ch02\",",
        "\"control_root\":\"/sunapi/ch02\",",
        "\"onvif_service_path\":null,",
        "\"unifi_camera_id\":null,",
        "\"stream_role\":\"main\",",
        "\"authentication\":null,",
        "\"retention_class\":\"site-policy:dining-7d\",",
        "\"rights_verdict_ref\":\"fldt:verdict:rustys-nvr-din02\",",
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
    let pk = ed25519_public_key(&SIGNING_SEED);
    format!(
        "{{\"schema\":\"{RIGHTS_KEYRING_SCHEMA}\",\"keys\":[{{\"key_id\":\"{KEY_ID}\",\"algorithm\":\"ed25519\",\"public_key_hex\":\"{}\"}}]}}",
        encode_lower_hex(&pk),
    )
}

fn sign_lease(
    manifest: &SiteManifest,
    source_idx: usize,
    use_context: RightsUseContext,
    verdict: RightsVerdictStatus,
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
        profile_id: "fldt:profile:rustys-ca-2026-rev03".to_owned(),
        policy_epoch: 21,
        decision_key: format!("dec:rustys:ep21:{}:{}", src.source_id, use_context.as_str()),
        use_context,
        linkage_scope: IdentityLinkageScope::SingleSite,
        verdict,
        cited_constraints: cited_constraints.into_iter().map(str::to_owned).collect(),
        required_notice_attested: true,
        excluded_zones: Vec::new(),
        max_retention_secs: Some(14 * 24 * 3600),
        issued_at_unix_ns: ISSUED_NS,
        expires_at_unix_ns: EXPIRES_NS,
        signing_key_id: KEY_ID.to_owned(),
    };
    Ok(payload.sign_ed25519(&SIGNING_SEED)?)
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

fn payment_attestations_json(
    manifest_digest: &str,
    ui_overlay: Option<PaymentSurfaceKind>,
) -> String {
    let surfaces: Vec<String> = PaymentSurfaceKind::ALL
        .iter()
        .map(|&s| {
            let mech = if Some(s) == ui_overlay {
                SourceMaskMechanism::UiOverlayOnly
            } else {
                SourceMaskMechanism::CameraPermanentMask
            };
            let snap = ContentDigest::sha256(format!("snap:{}", s.as_str()).as_bytes()).to_text();
            format!(
                "{{\"surface\":\"{}\",\"mechanism\":\"{}\",\"probe_snapshot_digest\":\"{}\",\"card_text_check_passed\":true,\"card_text_height_tenths_mm\":35,\"checked_at_unix_ns\":{}}}",
                s.as_str(),
                mech.as_str(),
                snap,
                ISSUED_NS + 1_000,
            )
        })
        .collect();
    format!(
        "[{{\"schema\":\"{}\",\"site_id\":\"site:rustys-upper-state\",\"source_id\":\"nvr:register-01\",\"manifest_digest\":\"{}\",\"source_generation\":7,\"peer\":\"10.44.0.21:554\",\"authority\":\"10.44.0.21:554\",\"presentation\":\"/onvif/ch01\",\"fldt_permit_id\":\"fldt:payment-permit:rustys-nvr-reg01\",\"attester_principal\":\"installer:alice-on-site\",\"attested_at_unix_ns\":{},\"expires_at_unix_ns\":{},\"surfaces\":[{}]}}]",
        PAYMENT_ZONE_ATTESTATION_SCHEMA,
        manifest_digest,
        ISSUED_NS,
        EXPIRES_NS,
        surfaces.join(","),
    )
}

fn onvif_request_json(
    manifest_digest: &str,
    source_gen: u64,
    device_service_path: &str,
    allow_audio: bool,
    idempotency_key: &str,
    extra_fields: &str,
) -> String {
    let plain = ContentDigest::sha256(b"owner-approval:lan-vpn-plaintext").to_text();
    format!(
        concat!(
            "{{",
            "\"schema\":\"fss.recorder_retrieval_request.v1\",",
            "\"site_id\":\"site:rustys-upper-state\",",
            "\"source_id\":\"nvr:register-01\",",
            "\"expected_manifest_digest\":\"{manifest_digest}\",",
            "\"expected_source_generation\":{source_gen},",
            "\"window_start_utc\":\"20251010T100000Z\",",
            "\"window_end_utc\":\"20251010T100200Z\",",
            "\"protocol\":{{",
            "\"kind\":\"onvif_profile_g\",",
            "\"device_service_path\":\"{device_service_path}\",",
            "\"service_root\":\"/onvif\",",
            "\"recording_token\":\"rec_ch01\",",
            "\"rtsp_peer\":\"10.44.0.21:554\",",
            "\"rtsp_authority\":\"10.44.0.21:554\",",
            "\"expected_replay_path_prefix\":\"/replay\",",
            "\"plaintext_approval\":\"{plain}\"",
            "}},",
            "\"allow_audio\":{allow_audio},",
            "\"idempotency_key\":\"{idempotency_key}\"",
            "{extra_fields}",
            "}}"
        ),
        manifest_digest = manifest_digest,
        source_gen = source_gen,
        device_service_path = device_service_path,
        plain = plain,
        allow_audio = allow_audio,
        idempotency_key = idempotency_key,
        extra_fields = extra_fields,
    )
}

fn vendor_request_json(manifest_digest: &str, idempotency_key: &str) -> String {
    let plain = ContentDigest::sha256(b"owner-approval:sunapi-ro").to_text();
    format!(
        concat!(
            "{{",
            "\"schema\":\"fss.recorder_retrieval_request.v1\",",
            "\"site_id\":\"site:rustys-upper-state\",",
            "\"source_id\":\"nvr:dining-02\",",
            "\"expected_manifest_digest\":\"{manifest_digest}\",",
            "\"expected_source_generation\":3,",
            "\"window_start_utc\":\"20251010T103000Z\",",
            "\"window_end_utc\":\"20251010T103500Z\",",
            "\"protocol\":{{",
            "\"kind\":\"vendor_playback_export\",",
            "\"vendor_profile\":\"hanwha_sunapi_read_only\",",
            "\"catalog_path\":\"/sunapi/catalog/ch02\",",
            "\"export_path_prefix\":\"/sunapi/export\",",
            "\"plaintext_approval\":\"{plain}\"",
            "}},",
            "\"allow_audio\":false,",
            "\"idempotency_key\":\"{idempotency_key}\"",
            "}}"
        ),
        manifest_digest = manifest_digest,
        plain = plain,
        idempotency_key = idempotency_key,
    )
}

#[test]
fn vit022_cli_check_retrieval_admits_onvif_profile_g_and_vendor_export_deterministically() -> Test {
    let dir = TempDir::new("admit")?;
    let m_path = dir.path().join("manifest.json");
    let k_path = dir.path().join("keyring.json");
    let l_path = dir.path().join("leases.json");
    let a_path = dir.path().join("attestations.json");
    let onvif_req_path = dir.path().join("onvif_req.json");
    let vendor_req_path = dir.path().join("vendor_req.json");

    let m_str = manifest_json();
    fs::write(&m_path, &m_str)?;
    let manifest = parse_manifest(m_str.as_bytes())?;
    let md = manifest.digest()?.to_text();
    fs::write(&k_path, keyring_json())?;
    fs::write(&a_path, payment_attestations_json(&md, None))?;

    let leases = vec![
        sign_lease(
            &manifest,
            0,
            RightsUseContext::Collect,
            RightsVerdictStatus::Allowed,
            vec![],
        )?,
        sign_lease(
            &manifest,
            0,
            RightsUseContext::Persist,
            RightsVerdictStatus::Allowed,
            vec![],
        )?,
        sign_lease(
            &manifest,
            0,
            RightsUseContext::Audio,
            RightsVerdictStatus::Allowed,
            vec![],
        )?,
        sign_lease(
            &manifest,
            1,
            RightsUseContext::Collect,
            RightsVerdictStatus::Allowed,
            vec![],
        )?,
        sign_lease(
            &manifest,
            1,
            RightsUseContext::Persist,
            RightsVerdictStatus::Allowed,
            vec![],
        )?,
    ];
    fs::write(&l_path, render_leases_json(&leases))?;
    fs::write(
        &onvif_req_path,
        onvif_request_json(&md, 7, "/onvif/device_service", true, "pos-exc-2201", ""),
    )?;
    fs::write(
        &vendor_req_path,
        vendor_request_json(&md, "pos-exc-2202-dining"),
    )?;

    let now_s = BASE_NOW_NS.to_string();
    let run_onvif = || -> Result<std::process::Output, Box<dyn std::error::Error>> {
        Ok(Command::new(fss_bin())
            .args([
                "site",
                "check-retrieval",
                "--manifest",
                m_path.to_str().ok_or("utf8")?,
                "--request",
                onvif_req_path.to_str().ok_or("utf8")?,
                "--leases",
                l_path.to_str().ok_or("utf8")?,
                "--keyring",
                k_path.to_str().ok_or("utf8")?,
                "--attestations",
                a_path.to_str().ok_or("utf8")?,
                "--now-unix-ns",
                &now_s,
                "--json",
            ])
            .output()?)
    };
    let o1 = run_onvif()?;
    let o2 = run_onvif()?;
    assert!(
        o1.status.success(),
        "onvif check-retrieval failed: {}",
        String::from_utf8_lossy(&o1.stdout)
    );
    assert_eq!(
        o1.stdout, o2.stdout,
        "check-retrieval must be byte-identical"
    );
    let v1 = parse_json(&String::from_utf8(o1.stdout)?)?;
    let obj1 = v1.object().ok_or("onvif admission obj")?;
    assert_eq!(
        obj1.get("schema").and_then(Value::text),
        Some("fss.site_retrieval_admission.v1")
    );
    assert_eq!(obj1.get("status").and_then(Value::text), Some("admitted"));
    assert_eq!(
        obj1.get("evaluated_at_unix_ns").and_then(|v| match v {
            Value::Number(s) => Some(s.as_str()),
            _ => None,
        }),
        Some(now_s.as_str())
    );
    assert_eq!(
        obj1.get("protocol").and_then(Value::text),
        Some("onvif_profile_g")
    );
    assert_eq!(obj1.get("allow_audio").and_then(Value::boolean), Some(true));
    assert_eq!(
        obj1.get("audio_verified").and_then(Value::boolean),
        Some(true)
    );
    assert_eq!(
        obj1.get("payment_floor_required").and_then(Value::boolean),
        Some(true)
    );
    assert_eq!(
        obj1.get("read_only_verified").and_then(Value::boolean),
        Some(true)
    );
    assert_eq!(
        obj1.get("device_contacted").and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        obj1.get("grants_control_authority")
            .and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        obj1.get("grants_capture_authority")
            .and_then(Value::boolean),
        Some(false)
    );

    // Non-payment camera using vendor_playback_export succeeds WITHOUT --attestations!
    let v_out = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            vendor_req_path.to_str().ok_or("utf8")?,
            "--leases",
            l_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(
        v_out.status.success(),
        "vendor check-retrieval failed: {}",
        String::from_utf8_lossy(&v_out.stdout)
    );
    let v2 = parse_json(&String::from_utf8(v_out.stdout)?)?;
    let obj2 = v2.object().ok_or("vendor admission obj")?;
    assert_eq!(
        obj2.get("protocol").and_then(Value::text),
        Some("vendor_playback_export")
    );
    assert_eq!(
        obj2.get("payment_floor_required").and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        obj2.get("audio_verified").and_then(Value::boolean),
        Some(false)
    );

    emit_caplog(
        "vit022_cli_check_retrieval_admits_onvif_profile_g_and_vendor_export_deterministically",
        "{\"onvif_admitted\":true,\"vendor_admitted\":true,\"deterministic\":true,\"device_contacted\":false}",
        "{\"onvif_admitted\":true,\"vendor_admitted\":true,\"deterministic\":true,\"device_contacted\":false}",
    );
    Ok(())
}

#[test]
fn vit022_cli_check_retrieval_refuses_control_paths_rights_denials_and_payment_floor_gaps() -> Test
{
    let dir = TempDir::new("refusals")?;
    let m_path = dir.path().join("manifest.json");
    let k_path = dir.path().join("keyring.json");
    let full_leases_path = dir.path().join("leases_full.json");
    let forbidden_leases_path = dir.path().join("leases_forbidden.json");
    let collect_only_leases_path = dir.path().join("leases_collect_only.json");
    let full_att_path = dir.path().join("att_full.json");
    let ui_att_path = dir.path().join("att_ui_overlay.json");

    let m_str = manifest_json();
    fs::write(&m_path, &m_str)?;
    let manifest = parse_manifest(m_str.as_bytes())?;
    let md = manifest.digest()?.to_text();
    fs::write(&k_path, keyring_json())?;
    fs::write(&full_att_path, payment_attestations_json(&md, None))?;
    fs::write(
        &ui_att_path,
        payment_attestations_json(&md, Some(PaymentSurfaceKind::RecorderExport)),
    )?;

    let col = sign_lease(
        &manifest,
        0,
        RightsUseContext::Collect,
        RightsVerdictStatus::Allowed,
        vec![],
    )?;
    let per = sign_lease(
        &manifest,
        0,
        RightsUseContext::Persist,
        RightsVerdictStatus::Allowed,
        vec![],
    )?;
    let per_forbid = sign_lease(
        &manifest,
        0,
        RightsUseContext::Persist,
        RightsVerdictStatus::Forbidden,
        vec!["contract:pos-retention-prohibited"],
    )?;
    fs::write(&full_leases_path, render_leases_json(&[col.clone(), per]))?;
    fs::write(
        &forbidden_leases_path,
        render_leases_json(&[col.clone(), per_forbid]),
    )?;
    fs::write(&collect_only_leases_path, render_leases_json(&[col]))?;
    let now_s = BASE_NOW_NS.to_string();

    // 1. PTZ control path refused BEFORE any rights/I/O with ERR-RECORDER-READONLY-001.
    let ptz_path = dir.path().join("ptz_req.json");
    fs::write(
        &ptz_path,
        onvif_request_json(&md, 7, "/onvif/ptz_service", false, "ref-ptz", ""),
    )?;
    let out_ptz = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            ptz_path.to_str().ok_or("utf8")?,
            "--leases",
            full_leases_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--attestations",
            full_att_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_ptz.status.success());
    let ptz_val = parse_json(&String::from_utf8(out_ptz.stdout)?)?;
    assert_eq!(
        ptz_val
            .object()
            .ok_or("ptz diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-READONLY-001")
    );

    // 2. Forbidden Persist lease refused with exact cited_constraints preserved!
    let ok_req_path = dir.path().join("ok_req.json");
    fs::write(
        &ok_req_path,
        onvif_request_json(&md, 7, "/onvif/device_service", false, "ref-forbid", ""),
    )?;
    let out_forbid = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            ok_req_path.to_str().ok_or("utf8")?,
            "--leases",
            forbidden_leases_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--attestations",
            full_att_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_forbid.status.success());
    let forbid_val = parse_json(&String::from_utf8(out_forbid.stdout)?)?;
    let forbid_obj = forbid_val.object().ok_or("forbid diag")?;
    assert_eq!(
        forbid_obj.get("error_id").and_then(Value::text),
        Some("ERR-RECORDER-RIGHTS-001")
    );
    let cited = forbid_obj
        .get("cited_constraints")
        .and_then(Value::array)
        .ok_or("cited constraints")?;
    assert_eq!(cited.len(), 1);
    assert_eq!(cited[0].text(), Some("contract:pos-retention-prohibited"));

    // 3. Payment camera with ui_overlay_only on RecorderExport refused with ERR-RECORDER-PAYMENT-FLOOR-001.
    let out_pay = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            ok_req_path.to_str().ok_or("utf8")?,
            "--leases",
            full_leases_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--attestations",
            ui_att_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_pay.status.success());
    let pay_val = parse_json(&String::from_utf8(out_pay.stdout)?)?;
    assert_eq!(
        pay_val
            .object()
            .ok_or("pay diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-PAYMENT-FLOOR-001")
    );

    // 4. allow_audio=true without Audio lease fails closed (INV-008).
    let audio_req_path = dir.path().join("audio_req.json");
    fs::write(
        &audio_req_path,
        onvif_request_json(&md, 7, "/onvif/device_service", true, "ref-audio", ""),
    )?;
    let out_audio = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            audio_req_path.to_str().ok_or("utf8")?,
            "--leases",
            full_leases_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--attestations",
            full_att_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_audio.status.success());
    let audio_val = parse_json(&String::from_utf8(out_audio.stdout)?)?;
    assert_eq!(
        audio_val
            .object()
            .ok_or("audio diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-RIGHTS-001")
    );

    // 5. Stale source_generation fails closed with ERR-RECORDER-STALE-GENERATION-001.
    let stale_req_path = dir.path().join("stale_req.json");
    fs::write(
        &stale_req_path,
        onvif_request_json(&md, 6, "/onvif/device_service", false, "ref-stale", ""),
    )?;
    let out_stale = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            stale_req_path.to_str().ok_or("utf8")?,
            "--leases",
            full_leases_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--attestations",
            full_att_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_stale.status.success());
    let stale_val = parse_json(&String::from_utf8(out_stale.stdout)?)?;
    assert_eq!(
        stale_val
            .object()
            .ok_or("stale diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-STALE-GENERATION-001")
    );

    // 6. Collect lease alone (missing Persist) fails closed with ERR-RECORDER-RIGHTS-001 (non-transitive).
    let out_no_persist = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            ok_req_path.to_str().ok_or("utf8")?,
            "--leases",
            collect_only_leases_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--attestations",
            full_att_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_no_persist.status.success());
    let no_persist_val = parse_json(&String::from_utf8(out_no_persist.stdout)?)?;
    assert_eq!(
        no_persist_val
            .object()
            .ok_or("no_persist diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-RIGHTS-001")
    );

    emit_caplog(
        "vit022_cli_check_retrieval_refuses_control_paths_rights_denials_and_payment_floor_gaps",
        "{\"ptz_refused\":true,\"forbidden_lease_cited\":true,\"payment_ui_overlay_refused\":true,\"audio_without_lease_refused\":true,\"stale_gen_refused\":true,\"collect_only_refused\":true}",
        "{\"ptz_refused\":true,\"forbidden_lease_cited\":true,\"payment_ui_overlay_refused\":true,\"audio_without_lease_refused\":true,\"stale_gen_refused\":true,\"collect_only_refused\":true}",
    );
    Ok(())
}

#[test]
fn vit022_cli_check_retrieval_never_echoes_credentials_or_unknown_fields_in_diagnostics() -> Test {
    let dir = TempDir::new("hygiene")?;
    let m_path = dir.path().join("manifest.json");
    let k_path = dir.path().join("keyring.json");
    let l_path = dir.path().join("leases.json");
    let cred_req_path = dir.path().join("cred_req.json");
    let unknown_req_path = dir.path().join("unknown_req.json");

    let m_str = manifest_json();
    fs::write(&m_path, &m_str)?;
    let manifest = parse_manifest(m_str.as_bytes())?;
    let md = manifest.digest()?.to_text();
    fs::write(&k_path, keyring_json())?;
    fs::write(&l_path, "[]")?;
    let now_s = BASE_NOW_NS.to_string();

    // 1. Credential-in-URI fails closed with ZERO echo in stdout/stderr!
    fs::write(
        &cred_req_path,
        onvif_request_json(
            &md,
            7,
            "/onvif/device_service",
            false,
            "rtsp://admin:SuperSecretPass22@10.44.0.21/live",
            "",
        ),
    )?;
    let out_cred = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            cred_req_path.to_str().ok_or("utf8")?,
            "--leases",
            l_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_cred.status.success());
    let stdout = String::from_utf8(out_cred.stdout)?;
    let stderr = String::from_utf8(out_cred.stderr)?;
    assert!(!stdout.contains("SuperSecretPass22"));
    assert!(!stderr.contains("SuperSecretPass22"));
    assert!(!stdout.contains("rtsp://admin"));
    let cred_val = parse_json(&stdout)?;
    assert_eq!(
        cred_val
            .object()
            .ok_or("cred diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-SENSITIVE-001")
    );

    // 2. Unknown field fails closed with ERR-RECORDER-REQUEST-001.
    fs::write(
        &unknown_req_path,
        onvif_request_json(
            &md,
            7,
            "/onvif/device_service",
            false,
            "hygiene-unknown-field",
            ",\"extra_flag\":true",
        ),
    )?;
    let out_unk = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            unknown_req_path.to_str().ok_or("utf8")?,
            "--leases",
            l_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_unk.status.success());
    let unk_val = parse_json(&String::from_utf8(out_unk.stdout)?)?;
    assert_eq!(
        unk_val
            .object()
            .ok_or("unk diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-REQUEST-001")
    );

    // 3. Missing required "schema" field fails closed with ERR-RECORDER-REQUEST-001.
    let no_schema_path = dir.path().join("no_schema_req.json");
    fs::write(&no_schema_path, "{\"site_id\":\"site:rustys-upper-state\"}")?;
    let out_nosch = Command::new(fss_bin())
        .args([
            "site",
            "check-retrieval",
            "--manifest",
            m_path.to_str().ok_or("utf8")?,
            "--request",
            no_schema_path.to_str().ok_or("utf8")?,
            "--leases",
            l_path.to_str().ok_or("utf8")?,
            "--keyring",
            k_path.to_str().ok_or("utf8")?,
            "--now-unix-ns",
            &now_s,
            "--json",
        ])
        .output()?;
    assert!(!out_nosch.status.success());
    let nosch_val = parse_json(&String::from_utf8(out_nosch.stdout)?)?;
    assert_eq!(
        nosch_val
            .object()
            .ok_or("nosch diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-RECORDER-REQUEST-001")
    );

    emit_caplog(
        "vit022_cli_check_retrieval_never_echoes_credentials_or_unknown_fields_in_diagnostics",
        "{\"credential_redacted\":true,\"unknown_field_refused\":true,\"missing_schema_refused\":true}",
        "{\"credential_redacted\":true,\"unknown_field_refused\":true,\"missing_schema_refused\":true}",
    );
    Ok(())
}
