#![forbid(unsafe_code)]
//! Canonical `fss site check-clock` CLI E2E contract tests for `VIT-019` (`fss-vit019-clock-witness-r6d9t`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::ContentDigest;
use fss_core::json_input::{Value, parse as parse_json};
use fss_reference::site::parse_manifest;

type Test = Result<(), Box<dyn std::error::Error>>;

static COUNTER: AtomicU64 = AtomicU64::new(1);

const WALL_NS: u64 = 1_760_000_000_000_000_000;
const MONO_NS: u64 = 500_000_000_000;
const OFFSET_NS: u64 = 12_000_000;
const UNCERTAINTY_NS: u64 = 25_000_000;

struct TempDir(PathBuf);
impl TempDir {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-vit019-cli-{label}-{}-{id}",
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
    let parsed = parse_manifest(manifest_json().as_bytes())?;
    Ok(parsed.digest()?.to_text())
}

fn probe_receipt_json(
    source_id: &str,
    generation: u64,
    peer: &str,
    path: &str,
    manifest_digest: &str,
    clock_evidence_json: &str,
) -> String {
    let sdp = ContentDigest::sha256(format!("sdp:{source_id}").as_bytes()).to_text();
    let sps = ContentDigest::sha256(format!("sps:{source_id}").as_bytes()).to_text();
    let pps = ContentDigest::sha256(format!("pps:{source_id}").as_bytes()).to_text();
    format!(
        concat!(
            "{{",
            "\"schema\":\"fss.site_probe_receipt.v1\",",
            "\"site_id\":\"site:rustys-upper-state\",",
            "\"source_id\":\"{source_id}\",",
            "\"manifest_digest\":\"{manifest_digest}\",",
            "\"source_generation\":{generation},",
            "\"peer\":\"{peer}\",",
            "\"authority\":\"{peer}\",",
            "\"presentation\":\"{path}\",",
            "\"control_root\":\"{path}\",",
            "\"media_index\":0,",
            "\"rtp_channel\":0,",
            "\"rtcp_channel\":1,",
            "\"sdp_digest\":\"{sdp}\",",
            "\"codec\":\"avc\",",
            "\"payload_type\":96,",
            "\"ssrc\":305419896,",
            "\"frame_duration_ticks\":3000,",
            "\"clock_rate_hz\":90000,",
            "\"observed_frames\":10,",
            "\"first_rtp_timestamp\":90000,",
            "\"last_rtp_timestamp\":117000,",
            "\"parameter_set_digests\":[\"{sps}\",\"{pps}\"],",
            "\"server_identity\":\"RtspServer/1.0\",",
            "\"clock_evidence\":{clock_evidence_json},",
            "\"clock_observation\":null",
            "}}"
        ),
        source_id = source_id,
        manifest_digest = manifest_digest,
        generation = generation,
        peer = peer,
        path = path,
        sdp = sdp,
        sps = sps,
        pps = pps,
        clock_evidence_json = clock_evidence_json,
    )
}

fn valid_clock_witness_json(uncertainty_ns: u64) -> String {
    format!(
        "{{\"wall_clock_unix_ns\":{WALL_NS},\"monotonic_ns\":{MONO_NS},\"ntp_offset_ns\":{OFFSET_NS},\"ntp_offset_direction\":\"ahead\",\"ntp_uncertainty_ns\":{uncertainty_ns}}}"
    )
}

fn parse_u64_field(
    obj: &std::collections::BTreeMap<String, Value>,
    key: &str,
) -> Result<u64, Box<dyn std::error::Error>> {
    match obj.get(key) {
        Some(Value::Number(raw)) => Ok(raw.parse::<u64>()?),
        _ => Err(format!("missing numeric field {key}").into()),
    }
}

#[test]
fn vit019_cli_check_clock_admits_ntp_witnessed_probes_and_surfaces_lying_vendor_without_narrowing()
-> Test {
    let dir = TempDir::new("admit-and-vendor")?;
    let manifest_path = dir.path().join("manifest.json");
    let probes_path = dir.path().join("probes.json");
    let claims_path = dir.path().join("vendor_claims.json");
    fs::write(&manifest_path, manifest_json())?;
    let m_digest = manifest_digest_text()?;

    let witness = valid_clock_witness_json(UNCERTAINTY_NS);
    let probes = format!(
        "[{},{}]",
        probe_receipt_json(
            "cam:register-01",
            2,
            "10.44.0.11:554",
            "/h264Preview_01_main",
            &m_digest,
            &witness,
        ),
        probe_receipt_json(
            "cam:dining-02",
            1,
            "10.44.0.12:554",
            "/h264Preview_02_main",
            &m_digest,
            &witness,
        )
    );
    fs::write(&probes_path, probes)?;

    // 1. Baseline check-clock without vendor claims: admitted, Estimated, zero disagreement.
    let out_base = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            probes_path.to_str().ok_or("utf8 probes path")?,
            "--json",
        ])
        .output()?;
    assert!(
        out_base.status.success(),
        "baseline check-clock failed: {}",
        String::from_utf8_lossy(&out_base.stdout)
    );
    let base_text = String::from_utf8(out_base.stdout)?;
    let base_val = parse_json(&base_text)?;
    let base_obj = base_val.object().ok_or("baseline object")?;
    assert_eq!(
        base_obj.get("schema").and_then(Value::text),
        Some("fss.site_clock_admission.v1")
    );
    assert_eq!(
        base_obj.get("status").and_then(Value::text),
        Some("admitted")
    );
    assert_eq!(
        base_obj.get("knowledge_state").and_then(Value::text),
        Some("estimated")
    );
    assert_eq!(
        base_obj
            .get("has_vendor_clock_disagreement")
            .and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        base_obj
            .get("camera_clock_promoted")
            .and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        base_obj
            .get("certifies_camera_exposure_time")
            .and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        base_obj
            .get("grants_capture_authority")
            .and_then(Value::boolean),
        Some(false)
    );
    let base_sources = base_obj
        .get("admitted_sources")
        .and_then(Value::array)
        .ok_or("baseline sources")?;
    assert_eq!(base_sources.len(), 2);
    let base_reg = base_sources[0].object().ok_or("register source")?;
    let base_earliest = parse_u64_field(base_reg, "earliest_ns")?;
    let base_latest = parse_u64_field(base_reg, "latest_ns")?;
    assert_eq!(parse_u64_field(base_reg, "heartbeat_count")?, 0);
    assert!(base_earliest < base_latest);

    // 2. Same probes + lying camera (+45 s ahead) and lying NVR (-120 s behind):
    //    MUST surface VendorClockDisagreement + Conflicted WITHOUT altering earliest_ns/latest_ns!
    let lying_cam_ns = WALL_NS + 45_000_000_000;
    let lying_nvr_ns = WALL_NS - 120_000_000_000;
    let raw_cam_digest = ContentDigest::sha256(b"raw-onvif-datetime-reply").to_text();
    let claims = format!(
        concat!(
            "[",
            "{{\"source_id\":\"cam:register-01\",\"origin\":\"camera_claim\",\"label\":\"onvif:system_datetime\",\"claimed_utc_ns\":{lying_cam_ns},\"raw_claim_digest\":\"{raw_cam_digest}\"}},",
            "{{\"source_id\":\"cam:dining-02\",\"origin\":\"nvr_claim\",\"label\":\"nvr:profile_g_meta\",\"claimed_utc_ns\":{lying_nvr_ns},\"raw_claim_digest\":null}}",
            "]"
        ),
        lying_cam_ns = lying_cam_ns,
        raw_cam_digest = raw_cam_digest,
        lying_nvr_ns = lying_nvr_ns,
    );
    fs::write(&claims_path, claims)?;

    let out_vendor = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            probes_path.to_str().ok_or("utf8 probes path")?,
            "--vendor-claims",
            claims_path.to_str().ok_or("utf8 claims path")?,
            "--json",
        ])
        .output()?;
    assert!(
        out_vendor.status.success(),
        "vendor-claims check-clock failed: {}",
        String::from_utf8_lossy(&out_vendor.stdout)
    );
    let vendor_text = String::from_utf8(out_vendor.stdout)?;
    let vendor_val = parse_json(&vendor_text)?;
    let vendor_obj = vendor_val.object().ok_or("vendor object")?;
    assert_eq!(
        vendor_obj
            .get("has_vendor_clock_disagreement")
            .and_then(Value::boolean),
        Some(true)
    );
    assert_eq!(
        vendor_obj.get("knowledge_state").and_then(Value::text),
        Some("conflicted")
    );
    let vendor_sources = vendor_obj
        .get("admitted_sources")
        .and_then(Value::array)
        .ok_or("vendor sources")?;
    let v_reg = vendor_sources[0].object().ok_or("v_reg")?;
    assert_eq!(parse_u64_field(v_reg, "earliest_ns")?, base_earliest);
    assert_eq!(parse_u64_field(v_reg, "latest_ns")?, base_latest);
    let cmps = v_reg
        .get("vendor_clock_comparisons")
        .and_then(Value::array)
        .ok_or("comparisons")?;
    assert_eq!(cmps.len(), 1);
    let cmp0 = cmps[0].object().ok_or("cmp0")?;
    assert_eq!(
        cmp0.get("disposition").and_then(Value::text),
        Some("vendor_clock_disagreement")
    );
    assert_eq!(
        cmp0.get("skew_direction").and_then(Value::text),
        Some("ahead_of_node_window")
    );
    assert_eq!(
        cmp0.get("narrowed_node_window").and_then(Value::boolean),
        Some(false)
    );
    assert_eq!(
        cmp0.get("promoted_to_node_witness")
            .and_then(Value::boolean),
        Some(false)
    );
    assert!(parse_u64_field(cmp0, "offset_outside_witness_ns")? > 40_000_000_000);

    // 3. Explicit --source subset selects only cam:register-01.
    let out_sub = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            probes_path.to_str().ok_or("utf8 probes path")?,
            "--source",
            "cam:register-01",
            "--json",
        ])
        .output()?;
    assert!(out_sub.status.success());
    let sub_val = parse_json(&String::from_utf8(out_sub.stdout)?)?;
    let sub_sources = sub_val
        .object()
        .ok_or("sub obj")?
        .get("admitted_sources")
        .and_then(Value::array)
        .ok_or("sub sources")?;
    assert_eq!(sub_sources.len(), 1);

    emit_caplog(
        "vit019_cli_check_clock_admits_ntp_witnessed_probes_and_surfaces_lying_vendor_without_narrowing",
        "{\"admitted\":true,\"disagreement_surfaced\":true,\"window_unchanged\":true,\"subset_count\":1}",
        "{\"admitted\":true,\"disagreement_surfaced\":true,\"window_unchanged\":true,\"subset_count\":1}",
    );
    Ok(())
}

#[test]
fn vit019_cli_check_clock_refuses_missing_witness_excess_uncertainty_and_duplicate_source() -> Test
{
    let dir = TempDir::new("refusals")?;
    let manifest_path = dir.path().join("manifest.json");
    fs::write(&manifest_path, manifest_json())?;
    let m_digest = manifest_digest_text()?;

    // 1. Missing clock_evidence on one source -> ERR-SITE-CLOCK-MISSING-WITNESS-001.
    let missing_path = dir.path().join("probes_missing.json");
    let probes_missing = format!(
        "[{},{}]",
        probe_receipt_json(
            "cam:register-01",
            2,
            "10.44.0.11:554",
            "/h264Preview_01_main",
            &m_digest,
            &valid_clock_witness_json(UNCERTAINTY_NS),
        ),
        probe_receipt_json(
            "cam:dining-02",
            1,
            "10.44.0.12:554",
            "/h264Preview_02_main",
            &m_digest,
            "null",
        )
    );
    fs::write(&missing_path, probes_missing)?;

    let out_missing = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            missing_path.to_str().ok_or("utf8 missing path")?,
            "--json",
        ])
        .output()?;
    assert!(!out_missing.status.success());
    let missing_val = parse_json(&String::from_utf8(out_missing.stdout)?)?;
    assert_eq!(
        missing_val
            .object()
            .ok_or("missing diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SITE-CLOCK-MISSING-WITNESS-001")
    );

    // 2. Uncertainty exceeding explicit --max-uncertainty-ns -> ERR-SITE-CLOCK-CORRELATION-001.
    let wide_path = dir.path().join("probes_wide.json");
    let probes_wide = format!(
        "[{},{}]",
        probe_receipt_json(
            "cam:register-01",
            2,
            "10.44.0.11:554",
            "/h264Preview_01_main",
            &m_digest,
            &valid_clock_witness_json(500_000_000),
        ),
        probe_receipt_json(
            "cam:dining-02",
            1,
            "10.44.0.12:554",
            "/h264Preview_02_main",
            &m_digest,
            &valid_clock_witness_json(25_000_000),
        )
    );
    fs::write(&wide_path, probes_wide)?;

    let out_wide = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            wide_path.to_str().ok_or("utf8 wide path")?,
            "--max-uncertainty-ns",
            "100000000",
            "--json",
        ])
        .output()?;
    assert!(!out_wide.status.success());
    let wide_val = parse_json(&String::from_utf8(out_wide.stdout)?)?;
    assert_eq!(
        wide_val
            .object()
            .ok_or("wide diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SITE-CLOCK-CORRELATION-001")
    );

    // 3. Duplicate --source fails closed.
    let out_dup = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            wide_path.to_str().ok_or("utf8 wide path")?,
            "--source",
            "cam:register-01",
            "--source",
            "cam:register-01",
            "--json",
        ])
        .output()?;
    assert!(!out_dup.status.success());
    let dup_val = parse_json(&String::from_utf8(out_dup.stdout)?)?;
    assert_eq!(
        dup_val
            .object()
            .ok_or("dup diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SITE-CLOCK-INPUT-001")
    );

    // 4. Foreign/unknown probe receipt inside probes.json fails closed even under --source subset.
    let unknown_probe_path = dir.path().join("probes_unknown.json");
    let probes_unknown = format!(
        "[{},{}]",
        probe_receipt_json(
            "cam:register-01",
            2,
            "10.44.0.11:554",
            "/h264Preview_01_main",
            &m_digest,
            &valid_clock_witness_json(UNCERTAINTY_NS),
        ),
        probe_receipt_json(
            "cam:rogue-99",
            1,
            "10.44.0.99:554",
            "/h264Preview_99_main",
            &m_digest,
            &valid_clock_witness_json(UNCERTAINTY_NS),
        )
    );
    fs::write(&unknown_probe_path, probes_unknown)?;
    let out_rogue = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            unknown_probe_path
                .to_str()
                .ok_or("utf8 unknown probe path")?,
            "--source",
            "cam:register-01",
            "--json",
        ])
        .output()?;
    assert!(!out_rogue.status.success());
    let rogue_val = parse_json(&String::from_utf8(out_rogue.stdout)?)?;
    assert_eq!(
        rogue_val
            .object()
            .ok_or("rogue diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SITE-CLOCK-UNKNOWN-SOURCE-001")
    );

    emit_caplog(
        "vit019_cli_check_clock_refuses_missing_witness_excess_uncertainty_and_duplicate_source",
        "{\"missing_refused\":true,\"uncertainty_refused\":true,\"duplicate_source_refused\":true,\"unknown_probe_refused\":true}",
        "{\"missing_refused\":true,\"uncertainty_refused\":true,\"duplicate_source_refused\":true,\"unknown_probe_refused\":true}",
    );
    Ok(())
}

#[test]
fn vit019_cli_check_clock_never_echoes_credentials_or_unknown_fields_in_diagnostics() -> Test {
    let dir = TempDir::new("hygiene")?;
    let manifest_path = dir.path().join("manifest.json");
    let probes_path = dir.path().join("probes.json");
    let secret_claims_path = dir.path().join("secret_claims.json");
    let unknown_field_path = dir.path().join("unknown_claims.json");
    fs::write(&manifest_path, manifest_json())?;
    let m_digest = manifest_digest_text()?;

    let witness = valid_clock_witness_json(UNCERTAINTY_NS);
    let probes = format!(
        "[{},{}]",
        probe_receipt_json(
            "cam:register-01",
            2,
            "10.44.0.11:554",
            "/h264Preview_01_main",
            &m_digest,
            &witness,
        ),
        probe_receipt_json(
            "cam:dining-02",
            1,
            "10.44.0.12:554",
            "/h264Preview_02_main",
            &m_digest,
            &witness,
        )
    );
    fs::write(&probes_path, probes)?;

    let secret_token = "rtsp://admin:SuperSecretPass99@10.44.0.11/live";
    let secret_claims = format!(
        "[{{\"source_id\":\"cam:register-01\",\"origin\":\"camera_claim\",\"label\":\"{secret_token}\",\"claimed_utc_ns\":{WALL_NS},\"raw_claim_digest\":null}}]"
    );
    fs::write(&secret_claims_path, secret_claims)?;

    let out_secret = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            probes_path.to_str().ok_or("utf8 probes path")?,
            "--vendor-claims",
            secret_claims_path.to_str().ok_or("utf8 secret path")?,
            "--json",
        ])
        .output()?;
    assert!(!out_secret.status.success());
    let stdout = String::from_utf8(out_secret.stdout)?;
    let stderr = String::from_utf8(out_secret.stderr)?;
    assert!(!stdout.contains("SuperSecretPass99"));
    assert!(!stderr.contains("SuperSecretPass99"));
    assert!(!stdout.contains("rtsp://admin"));
    let sec_val = parse_json(&stdout)?;
    assert_eq!(
        sec_val
            .object()
            .ok_or("sec diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SITE-CLOCK-SENSITIVE-001")
    );

    // Unknown field in vendor claims JSON must fail closed.
    let bad_claims = format!(
        "[{{\"source_id\":\"cam:register-01\",\"origin\":\"camera_claim\",\"label\":\"onvif:time\",\"claimed_utc_ns\":{WALL_NS},\"extra_field\":true}}]"
    );
    fs::write(&unknown_field_path, bad_claims)?;
    let out_unknown = Command::new(fss_bin())
        .args([
            "site",
            "check-clock",
            "--manifest",
            manifest_path.to_str().ok_or("utf8 manifest path")?,
            "--probes",
            probes_path.to_str().ok_or("utf8 probes path")?,
            "--vendor-claims",
            unknown_field_path.to_str().ok_or("utf8 unknown path")?,
            "--json",
        ])
        .output()?;
    assert!(!out_unknown.status.success());
    let unk_val = parse_json(&String::from_utf8(out_unknown.stdout)?)?;
    assert_eq!(
        unk_val
            .object()
            .ok_or("unk diag")?
            .get("error_id")
            .and_then(Value::text),
        Some("ERR-SITE-CLOCK-INPUT-001")
    );

    emit_caplog(
        "vit019_cli_check_clock_never_echoes_credentials_or_unknown_fields_in_diagnostics",
        "{\"credential_redacted\":true,\"unknown_field_refused\":true}",
        "{\"credential_redacted\":true,\"unknown_field_refused\":true}",
    );
    Ok(())
}
