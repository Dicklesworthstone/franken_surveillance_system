#![forbid(unsafe_code)]
//! Canonical `fss site check-payment` CLI E2E contract tests for `VIT-011` (`fss-vit-je36t.11`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_core::json_input::parse as parse_json;
use fss_reference::site::payment_zone::{
    PAYMENT_ZONE_ATTESTATION_SCHEMA, PaymentSurfaceKind, SourceMaskMechanism,
};

type Test = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(1);

const BASE_NOW_NS: u64 = 1_760_000_000_000_000_000;
const VALID_FROM_NS: u64 = 1_759_900_000_000_000_000;
const EXPIRES_NS: u64 = 1_760_500_000_000_000_000;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-vit011-cli-{label}-{}-{id}",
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

fn manifest_digest_text() -> Result<String, Box<dyn std::error::Error>> {
    let parsed = fss_reference::site::parse_manifest(manifest_json().as_bytes())?;
    Ok(parsed.digest()?.to_text())
}

fn surfaces_json(
    omit: Option<PaymentSurfaceKind>,
    ui_overlay: Option<PaymentSurfaceKind>,
) -> String {
    let items: Vec<String> = PaymentSurfaceKind::ALL
        .iter()
        .filter(|&&s| Some(s) != omit)
        .map(|&s| {
            let mech = if Some(s) == ui_overlay {
                SourceMaskMechanism::UiOverlayOnly
            } else {
                SourceMaskMechanism::CameraPermanentMask
            };
            let snap = ContentDigest::sha256(format!("probe-snap:{}", s.as_str()).as_bytes());
            format!(
                "{{\"surface\":\"{}\",\"mechanism\":\"{}\",\"probe_snapshot_digest\":\"{}\",\"card_text_check_passed\":true,\"card_text_height_tenths_mm\":35,\"checked_at_unix_ns\":{}}}",
                s.as_str(),
                mech.as_str(),
                snap.to_text(),
                VALID_FROM_NS + 1_000,
            )
        })
        .collect();
    items.join(",")
}

fn build_att_json(
    manifest_digest: &str,
    source_generation: u64,
    fldt_permit_id: &str,
    presentation: &str,
    omit: Option<PaymentSurfaceKind>,
    ui_overlay: Option<PaymentSurfaceKind>,
) -> String {
    format!(
        "[{{\"schema\":\"{}\",\"site_id\":\"site:rustys-upper-state\",\"source_id\":\"cam:register-01\",\"manifest_digest\":\"{}\",\"source_generation\":{},\"peer\":\"10.44.0.11:554\",\"authority\":\"10.44.0.11:554\",\"presentation\":\"{}\",\"fldt_permit_id\":\"{}\",\"attester_principal\":\"installer:alice-on-site\",\"attested_at_unix_ns\":{},\"expires_at_unix_ns\":{},\"surfaces\":[{}]}}]",
        PAYMENT_ZONE_ATTESTATION_SCHEMA,
        manifest_digest,
        source_generation,
        presentation,
        fldt_permit_id,
        VALID_FROM_NS,
        EXPIRES_NS,
        surfaces_json(omit, ui_overlay),
    )
}

#[test]
fn vit011_cli_check_payment_admits_complete_attestation_and_selected_subset() -> Test {
    let dir = TempDir::new("admit")?;
    let m_path = dir.path().join("manifest.json");
    let a_path = dir.path().join("attestations.json");
    fs::write(&m_path, manifest_json())?;
    let md = manifest_digest_text()?;
    fs::write(
        &a_path,
        build_att_json(
            &md,
            2,
            "fldt:payment-permit:rustys-reg01-v1",
            "/h264Preview_01_main",
            None,
            None,
        ),
    )?;

    let out = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            a_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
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
    let obj = doc.object().expect("json object");
    assert_eq!(
        obj.get("schema").and_then(|v| v.text()),
        Some("fss.site_payment_admission.v1")
    );
    assert_eq!(obj.get("status").and_then(|v| v.text()), Some("admitted"));
    assert_eq!(
        obj.get("grants_capture_authority")
            .and_then(|v| v.boolean()),
        Some(false)
    );
    assert_eq!(
        obj.get("decode_masks_satisfy_floor")
            .and_then(|v| v.boolean()),
        Some(false)
    );
    assert_eq!(
        obj.get("admitted_sources")
            .and_then(|v| v.array())
            .map(|a| a.len()),
        Some(2)
    );

    // Explicit --source selection checks only the named source cleanly.
    let sub_out = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            a_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
            "--source",
            "cam:register-01",
        ])
        .output()?;
    assert!(sub_out.status.success());
    let sub_doc = parse_json(&String::from_utf8(sub_out.stdout)?)?;
    assert_eq!(
        sub_doc
            .object()
            .and_then(|o| o.get("admitted_sources"))
            .and_then(|v| v.array())
            .map(|a| a.len()),
        Some(1)
    );

    emit_caplog(
        "vit011_cli_check_payment_admits_complete_attestation_and_selected_subset",
        "{\"exit\":0,\"admitted\":2}",
        "{\"exit\":0,\"admitted\":2}",
    );
    Ok(())
}

#[test]
fn vit011_cli_check_payment_refuses_missing_surface_ui_overlay_stale_and_empty_even_with_decode_mask()
-> Test {
    let dir = TempDir::new("refuse")?;
    let m_path = dir.path().join("manifest.json");
    fs::write(&m_path, manifest_json())?;
    let md = manifest_digest_text()?;

    // 1. Missing failover surface -> fails closed naming failover.
    let miss_path = dir.path().join("missing_failover.json");
    fs::write(
        &miss_path,
        build_att_json(
            &md,
            2,
            "fldt:payment-permit:rustys-reg01-v1",
            "/h264Preview_01_main",
            Some(PaymentSurfaceKind::Failover),
            None,
        ),
    )?;
    let out_miss = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            miss_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
        ])
        .output()?;
    assert!(!out_miss.status.success());
    let miss_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out_miss.stdout),
        String::from_utf8_lossy(&out_miss.stderr)
    );
    assert!(
        miss_txt.contains("ERR-SITE-PAYMENT-SURFACE-001"),
        "{miss_txt}"
    );
    assert!(miss_txt.contains("failover"), "{miss_txt}");

    // 2. UI overlay only on substream -> refused naming substream.
    let ui_path = dir.path().join("ui_overlay.json");
    fs::write(
        &ui_path,
        build_att_json(
            &md,
            2,
            "fldt:payment-permit:rustys-reg01-v1",
            "/h264Preview_01_main",
            None,
            Some(PaymentSurfaceKind::Substream),
        ),
    )?;
    let out_ui = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            ui_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
        ])
        .output()?;
    assert!(!out_ui.status.success());
    let ui_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out_ui.stdout),
        String::from_utf8_lossy(&out_ui.stderr)
    );
    assert!(
        ui_txt.contains("ERR-SITE-PAYMENT-UI-OVERLAY-001"),
        "{ui_txt}"
    );
    assert!(ui_txt.contains("substream"), "{ui_txt}");

    // 3. Empty attestation list (even though manifest has valid payment_masks) -> refused!
    let empty_path = dir.path().join("empty.json");
    fs::write(&empty_path, "[]")?;
    let out_empty = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            empty_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
        ])
        .output()?;
    assert!(!out_empty.status.success());
    let empty_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out_empty.stdout),
        String::from_utf8_lossy(&out_empty.stderr)
    );
    assert!(
        empty_txt.contains("ERR-SITE-PAYMENT-MISSING-ATTESTATION-001"),
        "{empty_txt}"
    );

    // 4. Stale generation -> refused!
    let stale_path = dir.path().join("stale_gen.json");
    fs::write(
        &stale_path,
        build_att_json(
            &md,
            1,
            "fldt:payment-permit:rustys-reg01-v1",
            "/h264Preview_01_main",
            None,
            None,
        ),
    )?;
    let out_stale = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            stale_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
        ])
        .output()?;
    assert!(!out_stale.status.success());
    let stale_txt = format!(
        "{}{}",
        String::from_utf8_lossy(&out_stale.stdout),
        String::from_utf8_lossy(&out_stale.stderr)
    );
    assert!(
        stale_txt.contains("ERR-SITE-PAYMENT-STALE-GENERATION-001"),
        "{stale_txt}"
    );

    emit_caplog(
        "vit011_cli_check_payment_refuses_missing_surface_ui_overlay_stale_and_empty_even_with_decode_mask",
        "{\"refusals\":4}",
        "{\"refusals\":4}",
    );
    Ok(())
}

#[test]
fn vit011_cli_check_payment_never_echoes_pan_or_credentials_in_diagnostics() -> Test {
    let dir = TempDir::new("hygiene")?;
    let m_path = dir.path().join("manifest.json");
    fs::write(&m_path, manifest_json())?;
    let md = manifest_digest_text()?;

    let pan_canary = "4111-1111-1111-1111";
    let cred_canary = "canary_secret_9911";
    let pan_path = dir.path().join("pan_att.json");
    fs::write(
        &pan_path,
        build_att_json(
            &md,
            2,
            &format!("permit-{pan_canary}"),
            "/h264Preview_01_main",
            None,
            None,
        ),
    )?;
    let out_pan = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            pan_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
        ])
        .output()?;
    assert!(!out_pan.status.success());
    let combined_pan = format!(
        "{}{}",
        String::from_utf8_lossy(&out_pan.stdout),
        String::from_utf8_lossy(&out_pan.stderr)
    );
    assert!(
        combined_pan.contains("ERR-SITE-PAYMENT-SENSITIVE-001"),
        "{combined_pan}"
    );
    assert!(
        !combined_pan.contains("4111"),
        "PAN leaked into diagnostic: {combined_pan}"
    );

    let cred_path = dir.path().join("cred_att.json");
    fs::write(
        &cred_path,
        build_att_json(
            &md,
            2,
            "fldt:payment-permit:rustys-reg01-v1",
            &format!("/rtsp://admin:{cred_canary}@10.44.0.11/main"),
            None,
            None,
        ),
    )?;
    let out_cred = Command::new(fss_bin())
        .args([
            "site",
            "check-payment",
            "--json",
            "--manifest",
            m_path.to_str().expect("utf8"),
            "--attestations",
            cred_path.to_str().expect("utf8"),
            "--now-unix-ns",
            &BASE_NOW_NS.to_string(),
        ])
        .output()?;
    assert!(!out_cred.status.success());
    let combined_cred = format!(
        "{}{}",
        String::from_utf8_lossy(&out_cred.stdout),
        String::from_utf8_lossy(&out_cred.stderr)
    );
    assert!(
        combined_cred.contains("ERR-SITE-PAYMENT-SENSITIVE-001"),
        "{combined_cred}"
    );
    assert!(
        !combined_cred.contains(cred_canary),
        "credential leaked: {combined_cred}"
    );

    emit_caplog(
        "vit011_cli_check_payment_never_echoes_pan_or_credentials_in_diagnostics",
        "{\"pan_leaks\":0,\"cred_leaks\":0}",
        "{\"pan_leaks\":0,\"cred_leaks\":0}",
    );
    Ok(())
}
