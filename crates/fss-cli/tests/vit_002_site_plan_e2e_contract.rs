#![forbid(unsafe_code)]
//! VIT-002 (`fss-vit-je36t.2`) end-to-end differential & refusal contract suite through
//! the canonical `fss` and `fss-capture-rtsp` binaries.
//!
//! Proves with zero camera contact, zero credential reads, and zero media retention:
//! 1. Differential byte-for-byte equivalence between `fss site plan` (`fss.site_capture_plan.v1`)
//!    and direct `fss-capture-rtsp` invocations across AVC, HEVC (with credential-file path),
//!    and JPEG sources, with unique deterministic per-source identities and zero socket contact.
//! 2. Site approval digest invariance under receipt reordering and strict sensitivity to every
//!    coordinate (`epoch`, `stop-after-pictures`, manifest generation, receipt `ssrc`, and
//!    selected-source `--source` `fss.site_capture_plan.v2`).
//! 3. Atomic whole-site refusal on missing, extra/unknown, stale-manifest, or mismatched probes.
//! 4. Fail-closed refusals for `owner_authorized: false`, `plaintext: false`,
//!    `retain_originals: false`, payment privacy floor (`payment` zone / `payment_masks`),
//!    overlapping archive/pins roots, and ONVIF/UniFi sources without protected bindings.
//! 5. Protected ONVIF (`--onvif-bindings`) and UniFi (`--unifi-bindings`) differential
//!    equivalence against `fss-capture-rtsp from-onvif` / `from-unifi` plus zero-leak tampered
//!    binding refusal.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_cli::json_output::string;
use fss_core::ContentDigest;
use fss_core::json_input::{self, Value};
use fss_reference::site::parse_manifest;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        for _ in 0..128 {
            let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fss-vit002-{label}-{}-{seq}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        Err("could not allocate temp directory".into())
    }

    fn write(&self, name: &str, bytes: impl AsRef<[u8]>) -> TestResult<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, bytes)?;
        Ok(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bin_path(native: bool) -> TestResult<PathBuf> {
    let env_key = if native {
        "FSS_CAPTURE_RTSP_BIN"
    } else {
        "FSS_BIN"
    };
    std::env::var_os(env_key)
        .map(PathBuf::from)
        .or_else(|| {
            let bin = option_env!("CARGO_BIN_EXE_fss")?;
            Some(if native {
                fss_cli::multicall::test_shim_path(bin, "fss-capture-rtsp")
            } else {
                PathBuf::from(bin)
            })
        })
        .ok_or_else(|| format!("required CLI binary unavailable: {env_key}").into())
}

fn run_bin(native: bool, args: &[OsString]) -> TestResult<Output> {
    Ok(Command::new(bin_path(native)?).args(args).output()?)
}

fn parse_good_json(output: &Output) -> TestResult<Value> {
    assert!(
        output.status.success(),
        "expected success; exit={:?} stdout={} stderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(json_input::parse(std::str::from_utf8(&output.stdout)?)?)
}

fn field<'a>(value: &'a Value, key: &str) -> TestResult<&'a Value> {
    value
        .object()
        .and_then(|obj| obj.get(key))
        .ok_or_else(|| format!("missing field: {key}").into())
}

fn text<'a>(value: &'a Value, key: &str) -> TestResult<&'a str> {
    field(value, key)?
        .text()
        .ok_or_else(|| format!("field {key} is not string").into())
}

fn boolean(value: &Value, key: &str) -> TestResult<bool> {
    field(value, key)?
        .boolean()
        .ok_or_else(|| format!("field {key} is not boolean").into())
}

fn items<'a>(value: &'a Value, key: &str) -> TestResult<&'a [Value]> {
    field(value, key)?
        .array()
        .ok_or_else(|| format!("field {key} is not array").into())
}

fn argv(source: &Value) -> TestResult<Vec<OsString>> {
    items(source, "argv")?
        .iter()
        .map(|entry| {
            entry
                .text()
                .map(OsString::from)
                .ok_or_else(|| "non-string argv entry".into())
        })
        .collect()
}

fn flag_value<'a>(args: &'a [OsString], key: &str) -> TestResult<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == key)
        .and_then(|pair| pair[1].to_str())
        .ok_or_else(|| format!("missing flag {key}").into())
}

fn assert_refused(output: &Output, expected_code: &str, canaries: &[&str]) -> TestResult<Value> {
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit 2; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "site plan refusal wrote stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout_str = std::str::from_utf8(&output.stdout)?;
    for canary in canaries {
        assert!(
            !stdout_str.contains(canary),
            "diagnostic leaked forbidden canary into stdout"
        );
    }
    let diag = json_input::parse(stdout_str)?;
    assert_eq!(text(&diag, "schema")?, "fss.site_diagnostic.v1");
    assert_eq!(text(&diag, "error_id")?, expected_code);
    for flag in [
        "device_contacted",
        "credentials_read",
        "effect_started",
        "partial_plan",
    ] {
        assert!(!boolean(&diag, flag)?, "{flag} must be false on refusal");
    }
    Ok(diag)
}

fn build_three_codec_fixture(
    dir: &TempDir,
    peer: &str,
    generation: u64,
    ssrc_front: u32,
) -> TestResult<(PathBuf, PathBuf, ContentDigest)> {
    let addr: std::net::SocketAddr = peer.parse()?;
    let authority = format!("camera.vit002:{}", addr.port());
    let cred_path = dir.0.join("credentials-never-opened");
    let cred_str = string(cred_path.to_str().ok_or("non-UTF-8 cred path")?);

    let manifest_json = format!(
        r#"{{
  "schema": "fss.site_camera_manifest.v1",
  "site_id": "site:vit002-multi",
  "generation": {generation},
  "network_route": "lan",
  "sources": [
    {{
      "source_id": "source:front",
      "generation": 1,
      "kind": "rtsp",
      "peer": {peer_s},
      "authority": {auth_s},
      "presentation": "/cam/0/main",
      "control_root": "/cam/0",
      "stream_role": "main",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:vit002",
      "zones": [],
      "payment_masks": [],
      "max_connections": 2,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }},
    {{
      "source_id": "source:back",
      "generation": 1,
      "kind": "nvr_channel",
      "peer": {peer_s},
      "authority": {auth_s},
      "presentation": "/cam/1/main",
      "control_root": "/cam/1",
      "stream_role": "main",
      "authentication": {{
        "credential_file": {cred_str},
        "realm": "owner-realm",
        "legacy_md5": false,
        "legacy_no_qop": false
      }},
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:vit002",
      "zones": [],
      "payment_masks": [],
      "max_connections": 2,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }},
    {{
      "source_id": "source:door",
      "generation": 1,
      "kind": "rtsp",
      "peer": {peer_s},
      "authority": {auth_s},
      "presentation": "/cam/2/sub",
      "control_root": "/cam/2",
      "stream_role": "sub",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:vit002",
      "zones": [],
      "payment_masks": [],
      "max_connections": 2,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }}
  ]
}}"#,
        peer_s = string(peer),
        auth_s = string(&authority),
    );
    let parsed_manifest = parse_manifest(manifest_json.as_bytes())?;
    let manifest_digest = parsed_manifest.digest()?;
    let digest_s = string(&manifest_digest.to_text());

    let avc_params = format!(
        "{},{}",
        string(&ContentDigest::sha256(b"vit002-avc-sps").to_text()),
        string(&ContentDigest::sha256(b"vit002-avc-pps").to_text()),
    );
    let hevc_params = format!(
        "{},{},{}",
        string(&ContentDigest::sha256(b"vit002-hevc-vps").to_text()),
        string(&ContentDigest::sha256(b"vit002-hevc-sps").to_text()),
        string(&ContentDigest::sha256(b"vit002-hevc-pps").to_text()),
    );

    let probes_json = format!(
        r#"[
  {{
    "schema": "fss.site_probe_receipt.v1",
    "site_id": "site:vit002-multi",
    "source_id": "source:front",
    "manifest_digest": {digest_s},
    "source_generation": 1,
    "peer": {peer_s},
    "authority": {auth_s},
    "presentation": "/cam/0/main",
    "control_root": "/cam/0",
    "media_index": 0,
    "rtp_channel": 0,
    "rtcp_channel": 1,
    "sdp_digest": {sdp0},
    "codec": "avc",
    "payload_type": 96,
    "ssrc": {ssrc_front},
    "frame_duration_ticks": 3600,
    "clock_rate_hz": 90000,
    "observed_frames": 4,
    "first_rtp_timestamp": 1000,
    "last_rtp_timestamp": 11800,
    "parameter_set_digests": [{avc_params}],
    "server_identity": "vit002-fixture"
  }},
  {{
    "schema": "fss.site_probe_receipt.v1",
    "site_id": "site:vit002-multi",
    "source_id": "source:back",
    "manifest_digest": {digest_s},
    "source_generation": 1,
    "peer": {peer_s},
    "authority": {auth_s},
    "presentation": "/cam/1/main",
    "control_root": "/cam/1",
    "media_index": 0,
    "rtp_channel": 0,
    "rtcp_channel": 1,
    "sdp_digest": {sdp1},
    "codec": "hevc",
    "payload_type": 98,
    "ssrc": 43,
    "frame_duration_ticks": 3600,
    "clock_rate_hz": 90000,
    "observed_frames": 4,
    "first_rtp_timestamp": 1000,
    "last_rtp_timestamp": 11800,
    "parameter_set_digests": [{hevc_params}],
    "server_identity": "vit002-fixture"
  }},
  {{
    "schema": "fss.site_probe_receipt.v1",
    "site_id": "site:vit002-multi",
    "source_id": "source:door",
    "manifest_digest": {digest_s},
    "source_generation": 1,
    "peer": {peer_s},
    "authority": {auth_s},
    "presentation": "/cam/2/sub",
    "control_root": "/cam/2",
    "media_index": 0,
    "rtp_channel": 0,
    "rtcp_channel": 1,
    "sdp_digest": {sdp2},
    "codec": "jpeg",
    "payload_type": 26,
    "ssrc": 44,
    "frame_duration_ticks": 3600,
    "clock_rate_hz": 90000,
    "observed_frames": 4,
    "first_rtp_timestamp": 1000,
    "last_rtp_timestamp": 11800,
    "parameter_set_digests": [],
    "server_identity": "vit002-fixture"
  }}
]"#,
        peer_s = string(peer),
        auth_s = string(&authority),
        sdp0 = string(&ContentDigest::sha256(b"vit002-sdp-0").to_text()),
        sdp1 = string(&ContentDigest::sha256(b"vit002-sdp-1").to_text()),
        sdp2 = string(&ContentDigest::sha256(b"vit002-sdp-2").to_text()),
    );

    let m_path = dir.write("manifest.json", manifest_json)?;
    let p_path = dir.write("probes.json", probes_json)?;
    Ok((m_path, p_path, manifest_digest))
}

fn plan_args(
    dir: &TempDir,
    manifest: &Path,
    probes: &Path,
    epoch: u64,
    stop_after: u64,
    selected: &[&str],
) -> Vec<OsString> {
    let mut args = vec![
        "site".into(),
        "plan".into(),
        "--manifest".into(),
        manifest.as_os_str().to_owned(),
        "--probes".into(),
        probes.as_os_str().to_owned(),
        "--archive-root".into(),
        dir.0.join("archive-parent").into_os_string(),
        "--pins-root".into(),
        dir.0.join("pins-parent").into_os_string(),
        "--epoch".into(),
        epoch.to_string().into(),
        "--stop-after-pictures".into(),
        stop_after.to_string().into(),
        "--json".into(),
    ];
    for source_id in selected {
        args.extend(["--source".into(), (*source_id).into()]);
    }
    args
}

#[allow(clippy::too_many_arguments)]
fn emit_caplog(
    step: &str,
    operation_id: &str,
    input_digest: ContentDigest,
    output_digest: ContentDigest,
    evidence_digest: ContentDigest,
    cases: u64,
    duration_ms: u128,
) {
    let payload = format!(
        "{{\"requirement_ids\":[\"VIT-002\"],\"operation_id\":\"{operation_id}\",\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"cases\":{cases},\"canary_leaks\":0}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn vit002_differential_byte_identical_plans_avc_hevc_jpeg() -> TestResult {
    let start = Instant::now();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let peer = listener.local_addr()?.to_string();

    let dir = TempDir::new("diff-avc-hevc-jpeg")?;
    let (m_path, p_path, manifest_digest) = build_three_codec_fixture(&dir, &peer, 1, 42)?;
    let args = plan_args(&dir, &m_path, &p_path, 7, 2, &[]);

    let out1 = run_bin(false, &args)?;
    let out2 = run_bin(false, &args)?;
    assert_eq!(out1.stdout, out2.stdout, "site plan nondeterministic");
    let site_text = std::str::from_utf8(&out1.stdout)?;
    let plan = parse_good_json(&out1)?;
    assert_eq!(text(&plan, "schema")?, "fss.site_capture_plan.v1");
    for flag in [
        "effects_started",
        "executor_available",
        "rights_leases_verified",
    ] {
        assert!(!boolean(&plan, flag)?, "{flag} must be false");
    }

    let sources = items(&plan, "sources")?;
    assert_eq!(sources.len(), 3);
    let mut identities: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let expected_codecs = ["avc", "hevc", "jpeg"];
    let expected_ids = ["source:front", "source:back", "source:door"];
    for (idx, source) in sources.iter().enumerate() {
        assert_eq!(text(source, "source_id")?, expected_ids[idx]);
        assert_eq!(text(source, "command")?, "fss-capture-rtsp");
        let native_argv = argv(source)?;
        assert!(!native_argv.iter().any(|tok| tok == "--approve"));
        if idx < 2 {
            assert_eq!(flag_value(&native_argv, "--codec")?, expected_codecs[idx]);
        } else {
            assert_eq!(native_argv.first().and_then(|s| s.to_str()), Some("jpeg"));
        }

        // Differential proof: direct `fss-capture-rtsp` execution produces byte-identical JSON.
        let native_out = run_bin(true, &native_argv)?;
        let native_text = std::str::from_utf8(&native_out.stdout)?;
        let native_json = parse_good_json(&native_out)?;
        assert_eq!(field(source, "native_plan")?, &native_json);
        assert_eq!(
            text(source, "native_approval")?,
            text(&native_json, "approval")?
        );
        assert!(
            site_text.contains(&format!("\"native_plan\":{}", native_text.trim_end())),
            "site plan altered native JSON preview bytes for {}",
            expected_ids[idx]
        );

        for flag in [
            "--root",
            "--sensor-id",
            "--stream-id",
            "--ingress",
            "--anchor",
            "--receive-clock",
        ] {
            identities
                .entry(flag)
                .or_default()
                .insert(flag_value(&native_argv, flag)?.to_owned());
        }
        if idx < 2 {
            for flag in ["--pins", "--timing-evidence", "--journal-id"] {
                identities
                    .entry(flag)
                    .or_default()
                    .insert(flag_value(&native_argv, flag)?.to_owned());
            }
        } else {
            let _ = flag_value(&native_argv, "--retention-evidence")?;
        }
    }
    for (flag, seen) in &identities {
        let want = if matches!(*flag, "--pins" | "--timing-evidence" | "--journal-id") {
            2
        } else {
            3
        };
        assert_eq!(
            seen.len(),
            want,
            "sources collided on deterministic identity {flag}"
        );
    }

    // Zero camera contact and zero filesystem side effects.
    assert!(matches!(
        listener.accept(),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock
    ));
    assert!(!dir.0.join("archive-parent").exists());
    assert!(!dir.0.join("pins-parent").exists());
    assert!(!dir.0.join("credentials-never-opened").exists());

    emit_caplog(
        "vit002_differential_byte_identical_plans_avc_hevc_jpeg",
        "op:vit002:site-plan-differential",
        manifest_digest,
        ContentDigest::sha256(&out1.stdout),
        ContentDigest::parse(text(&plan, "approval")?)?,
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit002_approval_digest_sensitivity_and_v2_selected_subset() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("sensitivity")?;
    let (m1, p1, manifest_digest) = build_three_codec_fixture(&dir, "127.0.0.1:8554", 1, 42)?;
    let base_plan = parse_good_json(&run_bin(false, &plan_args(&dir, &m1, &p1, 1, 2, &[]))?)?;
    let base_approval = text(&base_plan, "approval")?.to_owned();

    // Receipt reordering MUST preserve the exact site approval digest.
    let probes_val = json_input::parse(&fs::read_to_string(&p1)?)?;
    let mut rev_items = probes_val.array().ok_or("probes array")?.to_vec();
    rev_items.reverse();
    let rev_json = format!(
        "[{}]",
        rev_items
            .iter()
            .map(render_json)
            .collect::<Vec<_>>()
            .join(",")
    );
    let p_rev = dir.write("probes-rev.json", rev_json)?;
    let rev_plan = parse_good_json(&run_bin(false, &plan_args(&dir, &m1, &p_rev, 1, 2, &[]))?)?;
    assert_eq!(text(&rev_plan, "approval")?, base_approval);

    let mut approvals = BTreeSet::from([base_approval.clone()]);

    // 1. Different epoch.
    let p_epoch = parse_good_json(&run_bin(false, &plan_args(&dir, &m1, &p1, 2, 2, &[]))?)?;
    assert!(approvals.insert(text(&p_epoch, "approval")?.to_owned()));

    // 2. Different stop-after-pictures.
    let p_pics = parse_good_json(&run_bin(false, &plan_args(&dir, &m1, &p1, 1, 3, &[]))?)?;
    assert!(approvals.insert(text(&p_pics, "approval")?.to_owned()));

    // 3. Different manifest generation (rebound probes).
    let dir_g2 = TempDir::new("sensitivity-g2")?;
    let (m2, p2, _) = build_three_codec_fixture(&dir_g2, "127.0.0.1:8554", 2, 42)?;
    let p_gen = parse_good_json(&run_bin(false, &plan_args(&dir_g2, &m2, &p2, 1, 2, &[]))?)?;
    assert!(approvals.insert(text(&p_gen, "approval")?.to_owned()));

    // 4. Different receipt SSRC.
    let dir_ssrc = TempDir::new("sensitivity-ssrc")?;
    let (m3, p3, _) = build_three_codec_fixture(&dir_ssrc, "127.0.0.1:8554", 1, 99)?;
    let p_ssrc = parse_good_json(&run_bin(false, &plan_args(&dir_ssrc, &m3, &p3, 1, 2, &[]))?)?;
    assert!(approvals.insert(text(&p_ssrc, "approval")?.to_owned()));

    // 5. Explicit selected-source v2 subset (`--source source:front`).
    let single_probe_json = format!("[{}]", render_json(&probes_val.array().ok_or("array")?[0]));
    let p_single = dir.write("probe-single.json", single_probe_json)?;
    let p_v2 = parse_good_json(&run_bin(
        false,
        &plan_args(&dir, &m1, &p_single, 1, 2, &["source:front"]),
    )?)?;
    assert_eq!(text(&p_v2, "schema")?, "fss.site_capture_plan.v2");
    assert_eq!(items(&p_v2, "sources")?.len(), 1);
    assert!(approvals.insert(text(&p_v2, "approval")?.to_owned()));

    assert_eq!(approvals.len(), 6);
    emit_caplog(
        "vit002_approval_digest_sensitivity_and_v2_selected_subset",
        "op:vit002:site-plan-approval-sensitivity",
        manifest_digest,
        ContentDigest::sha256(
            approvals
                .into_iter()
                .collect::<Vec<_>>()
                .join("|")
                .as_bytes(),
        ),
        ContentDigest::parse(&base_approval)?,
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

fn render_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(v) => v.to_string(),
        Value::Number(v) => v.clone(),
        Value::Text(v) => string(v),
        Value::Array(xs) => format!(
            "[{}]",
            xs.iter().map(render_json).collect::<Vec<_>>().join(",")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(k, v)| format!("{}:{}", string(k), render_json(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

#[test]
fn vit002_missing_ambiguous_and_stale_probe_refusals() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("probe-refusals")?;
    let (m_path, p_path, manifest_digest) =
        build_three_codec_fixture(&dir, "127.0.0.1:8554", 1, 42)?;
    let probes_raw = fs::read_to_string(&p_path)?;
    let probes_val = json_input::parse(&probes_raw)?;
    let entries = probes_val.array().ok_or("probes array")?;
    let mut diag_bytes = Vec::new();

    // 1. Missing receipt for third source -> atomic whole-site refusal.
    let missing_p = dir.write(
        "missing.json",
        format!(
            "[{},{}]",
            render_json(&entries[0]),
            render_json(&entries[1])
        ),
    )?;
    let out = run_bin(false, &plan_args(&dir, &m_path, &missing_p, 1, 2, &[]))?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 2. Extra receipt for unknown source -> refused.
    let extra = render_json(&entries[0]).replacen("\"source:front\"", "\"source:ghost\"", 1);
    let extra_p = dir.write(
        "extra.json",
        format!(
            "[{},{},{},{}]",
            render_json(&entries[0]),
            render_json(&entries[1]),
            render_json(&entries[2]),
            extra
        ),
    )?;
    let out = run_bin(false, &plan_args(&dir, &m_path, &extra_p, 1, 2, &[]))?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 3. Stale manifest digest -> refused.
    let stale_digest = ContentDigest::sha256(b"stale-vit002").to_text();
    let stale_p = dir.write(
        "stale.json",
        probes_raw.replacen(&manifest_digest.to_text(), &stale_digest, 1),
    )?;
    let out = run_bin(false, &plan_args(&dir, &m_path, &stale_p, 1, 2, &[]))?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 4. Mismatched peer vs authority -> caught at schema parse (ERR-SITE-SCHEMA-001), and
    // self-consistent peer+authority disagreeing with manifest -> refused at plan (ERR-SITE-PLAN-001).
    let bad_peer_p = dir.write(
        "bad-peer.json",
        probes_raw.replacen("\"127.0.0.1:8554\"", "\"127.0.0.1:9999\"", 1),
    )?;
    let out = run_bin(false, &plan_args(&dir, &m_path, &bad_peer_p, 1, 2, &[]))?;
    assert_refused(&out, "ERR-SITE-SCHEMA-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    let wrong_endpoint_p = dir.write(
        "wrong-endpoint.json",
        probes_raw
            .replacen("\"127.0.0.1:8554\"", "\"127.0.0.1:9999\"", 1)
            .replacen("\"camera.vit002:8554\"", "\"camera.vit002:9999\"", 1),
    )?;
    let out = run_bin(
        false,
        &plan_args(&dir, &m_path, &wrong_endpoint_p, 1, 2, &[]),
    )?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    assert!(!dir.0.join("archive-parent").exists());
    assert!(!dir.0.join("pins-parent").exists());

    emit_caplog(
        "vit002_missing_ambiguous_and_stale_probe_refusals",
        "op:vit002:site-plan-probe-refusals",
        manifest_digest,
        ContentDigest::sha256(&diag_bytes),
        ContentDigest::sha256(b"vit002:atomic-probe-refusals"),
        5,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit002_policy_gates_payment_floor_and_unsupported_route_refusals() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("policy-gates")?;
    let (m_path, p_path, manifest_digest) =
        build_three_codec_fixture(&dir, "127.0.0.1:8554", 1, 42)?;
    let base_manifest = fs::read_to_string(&m_path)?;
    let base_probes = fs::read_to_string(&p_path)?;
    let mut diag_bytes = Vec::new();
    let canaries = ["credentials-never-opened", "owner-realm"];

    // 1. owner_authorized=false, plaintext=false, retain_originals=false, payment zone, payment mask.
    for (label, from, to) in [
        (
            "no-owner",
            "\"owner_authorized\": true",
            "\"owner_authorized\": false",
        ),
        (
            "no-plaintext",
            "\"plaintext\": true",
            "\"plaintext\": false",
        ),
        (
            "no-retain",
            "\"retain_originals\": true",
            "\"retain_originals\": false",
        ),
        (
            "payment-zone",
            "\"zones\": []",
            r#""zones":[{"zone_id":"z:pay","kind":"payment","vertices":[[0,0],[100000,0],[100000,100000]]}]"#,
        ),
        (
            "payment-mask",
            "\"payment_masks\": []",
            r#""payment_masks":[{"x":0,"y":0,"width":100000,"height":100000}]"#,
        ),
    ] {
        let mutated_m = base_manifest.replacen(from, to, 1);
        let new_digest = parse_manifest(mutated_m.as_bytes())?.digest()?.to_text();
        let mutated_p = base_probes.replace(&manifest_digest.to_text(), &new_digest);
        let mp = dir.write(&format!("{label}-m.json"), mutated_m)?;
        let pp = dir.write(&format!("{label}-p.json"), mutated_p)?;
        let out = run_bin(false, &plan_args(&dir, &mp, &pp, 1, 2, &[]))?;
        assert_refused(&out, "ERR-SITE-PLAN-001", &canaries)?;
        diag_bytes.extend_from_slice(&out.stdout);
    }

    // 2. Overlapping --archive-root and --pins-root refused.
    let overlap_args: Vec<OsString> = vec![
        "site".into(),
        "plan".into(),
        "--manifest".into(),
        m_path.as_os_str().to_owned(),
        "--probes".into(),
        p_path.as_os_str().to_owned(),
        "--archive-root".into(),
        dir.0.join("shared-root").into_os_string(),
        "--pins-root".into(),
        dir.0.join("shared-root").join("pins").into_os_string(),
        "--epoch".into(),
        "1".into(),
        "--stop-after-pictures".into(),
        "2".into(),
        "--json".into(),
    ];
    let out = run_bin(false, &overlap_args)?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &canaries)?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 3. ONVIF and UniFi sources without protected bindings fail closed cleanly.
    for (label, source_kind, extra_field) in [
        (
            "onvif-no-bind",
            "onvif",
            r#""onvif_service_path":"/onvif/device_service""#,
        ),
        (
            "unifi-no-bind",
            "unifi_protect",
            r#""unifi_camera_id":"cam:u1""#,
        ),
    ] {
        let m_txt = format!(
            r#"{{"schema":"fss.site_camera_manifest.v1","site_id":"site:unbound","generation":1,"network_route":"lan","sources":[{{"source_id":"source:only","generation":1,"kind":"{source_kind}","peer":"127.0.0.1:8554","authority":"cam.test:8554","presentation":null,"control_root":null,{extra_field},"stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:vit002","zones":[],"payment_masks":[],"max_connections":1,"owner_authorized":true,"plaintext":true,"retain_originals":true}}]}}"#
        );
        let md = parse_manifest(m_txt.as_bytes())?.digest()?.to_text();
        let p_txt = format!(
            r#"[{{"schema":"fss.site_probe_receipt.v1","site_id":"site:unbound","source_id":"source:only","manifest_digest":{},"source_generation":1,"peer":"127.0.0.1:8554","authority":"cam.test:8554","presentation":"/live","control_root":"/live","media_index":0,"rtp_channel":0,"rtcp_channel":1,"sdp_digest":{},"codec":"avc","payload_type":96,"ssrc":1,"frame_duration_ticks":3600,"clock_rate_hz":90000,"observed_frames":4,"first_rtp_timestamp":0,"last_rtp_timestamp":10800,"parameter_set_digests":[{},{}],"server_identity":"fixture"}}]"#,
            string(&md),
            string(&ContentDigest::sha256(b"sdp").to_text()),
            string(&ContentDigest::sha256(b"sps").to_text()),
            string(&ContentDigest::sha256(b"pps").to_text()),
        );
        let mp = dir.write(&format!("{label}-m.json"), m_txt)?;
        let pp = dir.write(&format!("{label}-p.json"), p_txt)?;
        let out = run_bin(false, &plan_args(&dir, &mp, &pp, 1, 2, &[]))?;
        assert_refused(&out, "ERR-SITE-PLAN-001", &canaries)?;
        diag_bytes.extend_from_slice(&out.stdout);
    }

    emit_caplog(
        "vit002_policy_gates_payment_floor_and_unsupported_route_refusals",
        "op:vit002:site-plan-policy-gates",
        manifest_digest,
        ContentDigest::sha256(&diag_bytes),
        ContentDigest::sha256(b"vit002:policy-gates"),
        8,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit002_protected_onvif_and_unifi_differential_roundtrip() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("onvif-unifi-diff")?;
    let archive_parent = dir.0.join("archive-parent");
    let pins_parent = dir.0.join("pins-parent");
    fs::create_dir(&archive_parent)?;
    fs::create_dir(&pins_parent)?;

    let private_file = |name: &str, bytes: &[u8]| -> TestResult<PathBuf> {
        let path = dir.0.join(name);
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(bytes)?;
        }
        #[cfg(not(unix))]
        fs::write(&path, bytes)?;
        Ok(path)
    };

    let rtsp_peer = "127.0.0.1:8554";
    let http_peer = "127.0.0.1:8080";
    let rtsp_auth = "camera.vit002:8554";
    let http_auth = "camera.vit002:8080";
    let onvif_path_canary = "VIT002_PRIVATE_ONVIF_PATH_CANARY";
    let unifi_token_canary = "VIT002_PRIVATE_UNIFI_TOKEN_CANARY";
    let unifi_cam = "cam:vit002-private";

    // Build 2-source manifest: source 0 = ONVIF, source 1 = UniFi Protect.
    let manifest_json = format!(
        r#"{{
  "schema": "fss.site_camera_manifest.v1",
  "site_id": "site:vit002-protected",
  "generation": 1,
  "network_route": "lan",
  "sources": [
    {{
      "source_id": "source:onvif-0",
      "generation": 1,
      "kind": "onvif",
      "peer": "{http_peer}",
      "authority": "{http_auth}",
      "presentation": null,
      "control_root": null,
      "onvif_service_path": "/onvif/device_service",
      "stream_role": "main",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:vit002",
      "zones": [],
      "payment_masks": [],
      "max_connections": 1,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }},
    {{
      "source_id": "source:unifi-1",
      "generation": 1,
      "kind": "unifi_protect",
      "peer": "{rtsp_peer}",
      "authority": "{rtsp_auth}",
      "presentation": null,
      "control_root": null,
      "unifi_camera_id": "{unifi_cam}",
      "stream_role": "main",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:vit002",
      "zones": [],
      "payment_masks": [],
      "max_connections": 1,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }}
  ]
}}"#
    );
    let manifest_digest = parse_manifest(manifest_json.as_bytes())?.digest()?;
    let md_s = string(&manifest_digest.to_text());

    let onvif_root = format!("/{onvif_path_canary}");
    let onvif_pres = format!("{onvif_root}/main");
    let unifi_pres = format!("/{unifi_token_canary}");

    let probes_json = format!(
        r#"[
  {{
    "schema": "fss.site_probe_receipt.v1",
    "site_id": "site:vit002-protected",
    "source_id": "source:onvif-0",
    "manifest_digest": {md_s},
    "source_generation": 1,
    "peer": "{rtsp_peer}",
    "authority": "{rtsp_auth}",
    "presentation": "{onvif_pres}",
    "control_root": "{onvif_root}",
    "media_index": 0,
    "rtp_channel": 0,
    "rtcp_channel": 1,
    "sdp_digest": {sdp0},
    "codec": "avc",
    "payload_type": 96,
    "ssrc": 101,
    "frame_duration_ticks": 3600,
    "clock_rate_hz": 90000,
    "observed_frames": 4,
    "first_rtp_timestamp": 1000,
    "last_rtp_timestamp": 11800,
    "parameter_set_digests": [{sps0},{pps0}],
    "server_identity": "vit002-onvif"
  }},
  {{
    "schema": "fss.site_probe_receipt.v1",
    "site_id": "site:vit002-protected",
    "source_id": "source:unifi-1",
    "manifest_digest": {md_s},
    "source_generation": 1,
    "peer": "{rtsp_peer}",
    "authority": "{rtsp_auth}",
    "presentation": "{unifi_pres}",
    "control_root": "{unifi_pres}",
    "media_index": 0,
    "rtp_channel": 0,
    "rtcp_channel": 1,
    "sdp_digest": {sdp1},
    "codec": "avc",
    "payload_type": 96,
    "ssrc": 102,
    "frame_duration_ticks": 3600,
    "clock_rate_hz": 90000,
    "observed_frames": 4,
    "first_rtp_timestamp": 1000,
    "last_rtp_timestamp": 11800,
    "parameter_set_digests": [{sps1},{pps1}],
    "server_identity": "vit002-unifi"
  }}
]"#,
        sdp0 = string(&ContentDigest::sha256(b"onvif-sdp").to_text()),
        sps0 = string(&ContentDigest::sha256(b"onvif-sps").to_text()),
        pps0 = string(&ContentDigest::sha256(b"onvif-pps").to_text()),
        sdp1 = string(&ContentDigest::sha256(b"unifi-sdp").to_text()),
        sps1 = string(&ContentDigest::sha256(b"unifi-sps").to_text()),
        pps1 = string(&ContentDigest::sha256(b"unifi-pps").to_text()),
    );

    let onboarding_plan = ContentDigest::sha256(b"vit002-onboarding-plan").to_text();
    let profile_digest = ContentDigest::sha256(b"vit002-onvif-profile").to_text();
    let handoff_bytes = format!(
        r#"{{"schema":"fss.onvif_rtsp_handoff.v1","onboarding_plan":{},"profile_digest":{},"peer":"{rtsp_peer}","authority":"{rtsp_auth}","uri":"rtsp://{rtsp_auth}{onvif_pres}","codec":"avc","invalid_after_connect":false,"invalid_after_reboot":false,"timeout":"PT0S","capture_authorized":false,"source_evidence":false}}"#,
        string(&onboarding_plan),
        string(&profile_digest),
    )
    .into_bytes();
    let handoff_path = private_file("private-onvif.json", &handoff_bytes)?;

    let unifi_bytes = format!(
        r#"{{"camera":{{"id":"{unifi_cam}","name":"VIT002_CAM","hasPackageCamera":false}},"streams":{{"high":"rtsps://{rtsp_auth}{unifi_pres}"}},"rtsp":{{"high":"rtsp://{rtsp_auth}{unifi_pres}"}}}}"#
    )
    .into_bytes();
    let unifi_export_path = private_file("private-unifi.json", &unifi_bytes)?;

    let onvif_bindings_json = format!(
        r#"{{"schema":"fss.site_onvif_bindings.v1","manifest_digest":{md_s},"sources":[{{"source_id":"source:onvif-0","source_file":{},"source_digest":{},"onboarding_plan":{},"profile_digest":{},"rtsp_peer":"{rtsp_peer}","rtsp_authority":"{rtsp_auth}","control_root":"{onvif_root}"}}]}}"#,
        string(handoff_path.to_str().ok_or("utf8")?),
        string(&ContentDigest::sha256(&handoff_bytes).to_text()),
        string(&onboarding_plan),
        string(&profile_digest),
    );
    let unifi_bindings_json = format!(
        r#"{{"schema":"fss.site_unifi_bindings.v1","manifest_digest":{md_s},"sources":[{{"source_id":"source:unifi-1","source_file":{},"source_digest":{},"quality":"high","stream_transport":"operator-rtsp"}}]}}"#,
        string(unifi_export_path.to_str().ok_or("utf8")?),
        string(&ContentDigest::sha256(&unifi_bytes).to_text()),
    );

    let m_path = dir.write("manifest.json", manifest_json)?;
    let p_path = dir.write("probes.json", probes_json)?;
    let ob_path = dir.write("onvif-bindings.json", &onvif_bindings_json)?;
    let ub_path = dir.write("unifi-bindings.json", &unifi_bindings_json)?;

    let mut args = plan_args(&dir, &m_path, &p_path, 3, 2, &[]);
    args.extend([
        "--onvif-bindings".into(),
        ob_path.as_os_str().to_owned(),
        "--unifi-bindings".into(),
        ub_path.as_os_str().to_owned(),
    ]);

    let out = run_bin(false, &args)?;
    #[cfg(target_os = "linux")]
    let (evidence_digest, cases) = {
        let site_text = std::str::from_utf8(&out.stdout)?;
        let plan = parse_good_json(&out)?;
        assert_eq!(text(&plan, "schema")?, "fss.site_capture_plan.v1");
        let sources = items(&plan, "sources")?;
        assert_eq!(sources.len(), 2);

        // Differential equivalence against real `fss-capture-rtsp from-onvif` and `from-unifi`.
        for (idx, subcmd) in ["from-onvif", "from-unifi"].into_iter().enumerate() {
            let native_argv = argv(&sources[idx])?;
            assert_eq!(native_argv.first().and_then(|s| s.to_str()), Some(subcmd));
            let native_out = run_bin(true, &native_argv)?;
            let native_text = std::str::from_utf8(&native_out.stdout)?;
            let native_json = parse_good_json(&native_out)?;
            assert_eq!(field(&sources[idx], "native_plan")?, &native_json);
            assert_eq!(
                text(&sources[idx], "native_approval")?,
                text(&native_json, "approval")?
            );
            assert!(site_text.contains(&format!("\"native_plan\":{}", native_text.trim_end())));
        }
        (ContentDigest::parse(text(&plan, "approval")?)?, 3)
    };
    #[cfg(not(target_os = "linux"))]
    let (evidence_digest, cases) = {
        assert_refused(
            &out,
            "ERR-SITE-ONVIF-INPUT-001",
            &[onvif_path_canary, unifi_token_canary],
        )?;
        (ContentDigest::sha256(b"vit002:non-linux-fail-closed"), 2)
    };

    // Tampered source_digest on binding MUST fail closed without leaking private canaries.
    let bad_ob = dir.write(
        "bad-onvif-bindings.json",
        onvif_bindings_json.replacen(
            &ContentDigest::sha256(&handoff_bytes).to_text(),
            &ContentDigest::sha256(b"tampered").to_text(),
            1,
        ),
    )?;
    let mut bad_args = plan_args(&dir, &m_path, &p_path, 3, 2, &[]);
    bad_args.extend([
        "--onvif-bindings".into(),
        bad_ob.as_os_str().to_owned(),
        "--unifi-bindings".into(),
        ub_path.as_os_str().to_owned(),
    ]);
    let bad_out = run_bin(false, &bad_args)?;
    assert_refused(
        &bad_out,
        "ERR-SITE-ONVIF-INPUT-001",
        &[onvif_path_canary, unifi_token_canary],
    )?;

    emit_caplog(
        "vit002_protected_onvif_and_unifi_differential_roundtrip",
        "op:vit002:site-plan-onvif-unifi-diff",
        manifest_digest,
        ContentDigest::sha256(&out.stdout),
        evidence_digest,
        cases,
        start.elapsed().as_millis(),
    );
    Ok(())
}
