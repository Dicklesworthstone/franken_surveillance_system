#![forbid(unsafe_code)]
//! VIT-001 (`fss-vit-je36t.1`) end-to-end contract suite through the canonical `fss` CLI binary:
//! `fss.site_camera_manifest.v1` and `fss.site_probe_receipt.v1` schemas + sans-IO parser.
//!
//! Proves with zero camera contact, zero credential reads, and zero media retention:
//! 1. Canonical `fss site validate --json` determinism over `fixtures/site/manifest.v1.json`
//!    (key-order/whitespace invariance, exact pinned manifest digest, zero side effects).
//! 2. `fss site probe-file --json` across all 3 native codecs (`avc`, `hevc`, `jpeg`) in
//!    `fixtures/site_probe/`, round-tripping emitted `fss.site_probe_receipt.v1` receipts into
//!    `fss_reference::site::parse_probe_receipts` and `fss site plan --json` with bit-identical
//!    replay.
//! 3. Malformed JSON, hard input/source bounds (`ERR-SITE-INPUT-LIMIT-001`), unknown inline
//!    credential fields, DNS hostname peers, credentialed URIs, and query-parameter secret
//!    attempts fail closed with exit 2, `fss.site_diagnostic.v1`, and zero canary/media leaks.
//! 4. Duplicate source/zone/probe (`ERR-SITE-DUPLICATE-001`), stale manifest digest
//!    (`ERR-SITE-STALE-MANIFEST-001`), and source generation/peer mismatch
//!    (`ERR-SITE-SOURCE-MISMATCH-001`) fail closed with zero side effects.
//! 5. All four source kinds (`rtsp`, `onvif`, `unifi_protect`, `nvr_channel`), `vpn` route,
//!    credential-file reference (never opened), declared `queue`/`register`/`door`/`payment`
//!    zones, payment-zone masks, and out-of-bounds mask + self-intersecting polygon refusals.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_cli::json_output::string;
use fss_core::ContentDigest;
use fss_core::json_input::{self, Value};
use fss_reference::site::{
    MAX_SITE_INPUT_BYTES, MAX_SITE_SOURCES, SiteError, parse_manifest, parse_probe_receipts,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

const SITE_MANIFEST: &str = include_str!("../../../fixtures/site/manifest.v1.json");
const SITE_PROBES: &str = include_str!("../../../fixtures/site/probes.v1.json");
const PROBE_MANIFEST: &[u8] = include_bytes!("../../../fixtures/site_probe/manifest.v1.json");
const AVC_DESCRIBE: &[u8] = include_bytes!("../../../fixtures/site_probe/avc.describe.rtsp");
const AVC_RTPDUMP: &[u8] = include_bytes!("../../../fixtures/site_probe/avc.rtpdump");
const HEVC_DESCRIBE: &[u8] = include_bytes!("../../../fixtures/site_probe/hevc.describe.rtsp");
const HEVC_RTPDUMP: &[u8] = include_bytes!("../../../fixtures/site_probe/hevc.rtpdump");
const JPEG_DESCRIBE: &[u8] = include_bytes!("../../../fixtures/site_probe/jpeg.describe.rtsp");
const JPEG_RTPDUMP: &[u8] = include_bytes!("../../../fixtures/site_probe/jpeg.rtpdump");

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> TestResult<Self> {
        for _ in 0..128 {
            let seq = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fss-vit001-{label}-{}-{seq}", std::process::id()));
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

fn fss_bin() -> TestResult<PathBuf> {
    std::env::var_os("FSS_BIN")
        .map(PathBuf::from)
        .or_else(|| option_env!("CARGO_BIN_EXE_fss").map(PathBuf::from))
        .ok_or_else(|| "fss CLI binary unavailable".into())
}

fn run_fss(args: &[OsString]) -> TestResult<Output> {
    Ok(Command::new(fss_bin()?).args(args).output()?)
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

fn render_json(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(v) => v.to_string(),
        Value::Number(v) => v.clone(),
        Value::Text(v) => string(v),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(render_json).collect::<Vec<_>>().join(",")
        ),
        Value::Object(fields) => format!(
            "{{{}}}",
            fields
                .iter()
                .map(|(k, v)| format!("{}:{}", string(k), render_json(v)))
                .collect::<Vec<_>>()
                .join(",")
        ),
    }
}

fn assert_refused(
    output: &Output,
    expected_error_id: &str,
    canaries: &[&str],
) -> TestResult<Value> {
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected exit 2; stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "site refusal wrote stderr: {}",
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
    assert_eq!(text(&diag, "phase")?, "execution");
    assert_eq!(text(&diag, "binary")?, "fss");
    assert_eq!(text(&diag, "command")?, "site");
    assert_eq!(text(&diag, "error_id")?, expected_error_id);
    assert_eq!(text(&diag, "exit_id")?, "EXIT-CLI-MALFORMED-VALUE-002");
    assert_eq!(field(&diag, "exit_code")?.integer(), Some(2));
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

fn validate_args(manifest: &Path) -> Vec<OsString> {
    vec![
        "site".into(),
        "validate".into(),
        "--manifest".into(),
        manifest.as_os_str().to_owned(),
        "--json".into(),
    ]
}

fn plan_args(dir: &TempDir, manifest: &Path, probes: &Path) -> Vec<OsString> {
    vec![
        "site".into(),
        "plan".into(),
        "--manifest".into(),
        manifest.as_os_str().to_owned(),
        "--probes".into(),
        probes.as_os_str().to_owned(),
        "--archive-root".into(),
        dir.0.join("archive-not-created").into_os_string(),
        "--pins-root".into(),
        dir.0.join("pins-not-created").into_os_string(),
        "--epoch".into(),
        "1".into(),
        "--stop-after-pictures".into(),
        "2".into(),
        "--json".into(),
    ]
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
        "{{\"requirement_ids\":[\"VIT-001\"],\"operation_id\":\"{operation_id}\",\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"evidence_digest\":\"{evidence_digest}\",\"cases\":{cases},\"canary_leaks\":0}}"
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

#[test]
fn vit001_canonical_manifest_validate_and_determinism() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("validate-det")?;
    let m1 = dir.write("manifest.v1.json", SITE_MANIFEST)?;
    let reordered = SITE_MANIFEST.replace(
        "\"site_id\": \"site:example\",\n  \"generation\": 1",
        "\"generation\": 1,\n  \"site_id\": \"site:example\"",
    );
    assert_ne!(SITE_MANIFEST, reordered);
    let m2 = dir.write("manifest-reordered.v1.json", format!("\n {reordered} \t"))?;
    let p_path = dir.write("probes.v1.json", SITE_PROBES)?;

    let out1 = run_fss(&validate_args(&m1))?;
    let val1 = parse_good_json(&out1)?;
    let out2 = run_fss(&validate_args(&m2))?;
    let val2 = parse_good_json(&out2)?;

    assert_eq!(
        out1.stdout, out2.stdout,
        "key order/whitespace altered output"
    );
    assert_eq!(text(&val1, "schema")?, "fss.site_validation.v1");
    assert_eq!(text(&val1, "status")?, "validated");
    assert_eq!(text(&val1, "site_id")?, "site:example");
    assert_eq!(field(&val1, "generation")?.integer(), Some(1));
    assert_eq!(field(&val1, "source_count")?.integer(), Some(2));
    assert_eq!(
        text(&val1, "manifest_digest")?,
        "sha256:c93f2ba998e9df18a00b7489355e5e7ff0e7edc2d7b45d344fc9402550df8a2e"
    );
    for flag in [
        "device_contacted",
        "credentials_read",
        "rights_verdict_verified",
        "capture_authorized",
    ] {
        assert!(!boolean(&val1, flag)?, "{flag} must be false");
    }
    assert_eq!(
        text(&val1, "manifest_digest")?,
        text(&val2, "manifest_digest")?
    );

    // Cross-check probes fixture against the validated manifest through `fss site plan`.
    let parsed_manifest = parse_manifest(SITE_MANIFEST.as_bytes())?;
    let parsed_probes = parse_probe_receipts(SITE_PROBES.as_bytes())?;
    assert_eq!(parsed_probes.len(), 2);
    for receipt in &parsed_probes {
        receipt.validate_for(&parsed_manifest)?;
    }
    let plan_out = run_fss(&plan_args(&dir, &m1, &p_path))?;
    let plan = parse_good_json(&plan_out)?;
    assert_eq!(text(&plan, "schema")?, "fss.site_capture_plan.v1");
    assert!(!dir.0.join("archive-not-created").exists());
    assert!(!dir.0.join("pins-not-created").exists());

    emit_caplog(
        "vit001_canonical_manifest_validate_and_determinism",
        "op:vit001:site-validate",
        ContentDigest::sha256(SITE_MANIFEST.as_bytes()),
        ContentDigest::sha256(&out1.stdout),
        parsed_manifest.digest()?,
        3,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit001_probe_file_avc_hevc_jpeg_and_plan_roundtrip() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("probe-file")?;
    let manifest_path = dir.write("manifest.v1.json", PROBE_MANIFEST)?;
    let manifest = parse_manifest(PROBE_MANIFEST)?;
    let manifest_input_digest = ContentDigest::sha256(PROBE_MANIFEST);
    let mut combined_out = Vec::new();
    let mut combined_evidence = Vec::new();

    for (codec, describe, rtpdump, expected_ssrc, expected_pt, expected_params) in [
        (
            "avc",
            AVC_DESCRIBE,
            AVC_RTPDUMP,
            0x1122_3344_u32,
            96_u8,
            2_usize,
        ),
        (
            "hevc",
            HEVC_DESCRIBE,
            HEVC_RTPDUMP,
            0x5566_7788_u32,
            98_u8,
            3_usize,
        ),
        (
            "jpeg",
            JPEG_DESCRIBE,
            JPEG_RTPDUMP,
            0x99aa_bbcc_u32,
            26_u8,
            0_usize,
        ),
    ] {
        let describe_path = dir.write(&format!("{codec}.describe.rtsp"), describe)?;
        let dump_path = dir.write(&format!("{codec}.rtpdump"), rtpdump)?;
        let args: Vec<OsString> = vec![
            "site".into(),
            "probe-file".into(),
            "--json".into(),
            "--manifest".into(),
            manifest_path.as_os_str().to_owned(),
            "--manifest-digest".into(),
            manifest_input_digest.to_text().into(),
            "--source".into(),
            "source:front".into(),
            "--describe-response".into(),
            describe_path.as_os_str().to_owned(),
            "--describe-digest".into(),
            ContentDigest::sha256(describe).to_text().into(),
            "--rtp-dump".into(),
            dump_path.as_os_str().to_owned(),
            "--rtp-dump-digest".into(),
            ContentDigest::sha256(rtpdump).to_text().into(),
            "--codec".into(),
            codec.into(),
        ];

        let out1 = run_fss(&args)?;
        let out2 = run_fss(&args)?;
        assert_eq!(
            out1.stdout, out2.stdout,
            "{codec} probe-file nondeterministic"
        );
        let report = parse_good_json(&out1)?;
        assert_eq!(text(&report, "schema")?, "fss.site_probe_observation.v1");
        assert_eq!(text(&report, "status")?, "measured");
        assert_eq!(
            text(&report, "manifest_digest")?,
            manifest.digest()?.to_text()
        );
        for flag in [
            "device_contacted",
            "credentials_read",
            "origin_authenticated",
            "current_liveness_verified",
            "custody_verified",
            "rights_verdict_verified",
            "capture_authorized",
            "media_bytes_returned",
        ] {
            assert!(!boolean(&report, flag)?, "{codec}: {flag} must be false");
        }

        let receipts_json = render_json(field(&report, "receipts")?);
        let parsed = parse_probe_receipts(receipts_json.as_bytes())?;
        assert_eq!(parsed.len(), 1);
        let receipt = &parsed[0];
        receipt.validate_for(&manifest)?;
        assert_eq!(receipt.ssrc, expected_ssrc);
        assert_eq!(receipt.payload_type, expected_pt);
        assert_eq!(receipt.parameter_set_digests.len(), expected_params);

        // Round-trip emitted probe receipt through `fss site plan --json`.
        let probes_path = dir.write(&format!("{codec}.probes.json"), &receipts_json)?;
        let plan_out = run_fss(&plan_args(&dir, &manifest_path, &probes_path))?;
        let plan = parse_good_json(&plan_out)?;
        assert_eq!(text(&plan, "schema")?, "fss.site_capture_plan.v1");

        combined_out.extend_from_slice(&out1.stdout);
        combined_evidence.extend_from_slice(receipt.digest()?.to_text().as_bytes());
    }

    assert!(!dir.0.join("archive-not-created").exists());
    assert!(!dir.0.join("pins-not-created").exists());

    emit_caplog(
        "vit001_probe_file_avc_hevc_jpeg_and_plan_roundtrip",
        "op:vit001:site-probe-file-and-plan",
        manifest_input_digest,
        ContentDigest::sha256(&combined_out),
        ContentDigest::sha256(&combined_evidence),
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit001_malformed_bounds_and_unknown_field_secret_refusals() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("malformed-bounds")?;
    let canaries = [
        "CANARY_SECRET_PASSWORD_991",
        "CANARY_USER_991",
        "CANARY_QUERY_SECRET_991",
        "CANARY_URI_PASS_991",
    ];
    let mut diag_bytes = Vec::new();

    // 1. Malformed JSON.
    let bad_json = dir.write("malformed.json", b"{not valid json")?;
    let out = run_fss(&validate_args(&bad_json))?;
    assert_refused(&out, "ERR-SITE-JSON-001", &canaries)?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 2. Oversized document (> MAX_SITE_INPUT_BYTES): CLI InputAuthority refuses ERR-SITE-INPUT-001
    // before reading, and sans-IO parse_manifest refuses SiteError::Limit (ERR-SITE-INPUT-LIMIT-001).
    let oversized_bytes = vec![b' '; MAX_SITE_INPUT_BYTES + 1];
    assert_eq!(parse_manifest(&oversized_bytes), Err(SiteError::Limit));
    assert_eq!(SiteError::Limit.code(), "ERR-SITE-INPUT-LIMIT-001");
    let oversized = dir.write("oversized.json", oversized_bytes)?;
    let out = run_fss(&validate_args(&oversized))?;
    assert_refused(&out, "ERR-SITE-INPUT-001", &canaries)?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 3. Too many sources (> MAX_SITE_SOURCES = 64).
    let mut sources = Vec::new();
    for idx in 0..=MAX_SITE_SOURCES {
        sources.push(format!(
            r#"{{"source_id":"source:{idx}","generation":1,"kind":"rtsp","peer":"192.0.2.10:554","authority":"cam.example:554","presentation":"/live/{idx}","control_root":"/live","stream_role":"main","authentication":null,"retention_class":"ordinary","rights_verdict_ref":"fldt:rights:example","zones":[],"payment_masks":[],"max_connections":1,"owner_authorized":true,"plaintext":true,"retain_originals":true}}"#
        ));
    }
    let too_many = dir.write(
        "too-many-sources.json",
        format!(
            r#"{{"schema":"fss.site_camera_manifest.v1","site_id":"site:too-many","generation":1,"network_route":"lan","sources":[{}]}}"#,
            sources.join(",")
        ),
    )?;
    let out = run_fss(&validate_args(&too_many))?;
    assert_refused(&out, "ERR-SITE-INPUT-LIMIT-001", &canaries)?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 4. Unknown fields smuggling inline credentials, DNS peer, credentialed URI, query secret.
    for (name, mutated) in [
        (
            "inline-password.json",
            SITE_MANIFEST.replacen(
                "\"site_id\":",
                "\"password\":\"CANARY_SECRET_PASSWORD_991\",\"site_id\":",
                1,
            ),
        ),
        (
            "inline-auth-secret.json",
            SITE_MANIFEST.replacen(
                "\"authentication\": null",
                "\"authentication\": {\"username\":\"CANARY_USER_991\",\"password\":\"CANARY_SECRET_PASSWORD_991\"}",
                1,
            ),
        ),
        (
            "dns-peer.json",
            SITE_MANIFEST.replacen("\"192.0.2.10:554\"", "\"camera.example:554\"", 1),
        ),
        (
            "uri-userinfo.json",
            SITE_MANIFEST.replacen(
                "\"camera-10.example:554\"",
                "\"CANARY_USER_991:CANARY_URI_PASS_991@camera-10.example:554\"",
                1,
            ),
        ),
        (
            "query-secret.json",
            SITE_MANIFEST.replacen(
                "\"/live/main\"",
                "\"/live/main?password=CANARY_QUERY_SECRET_991\"",
                1,
            ),
        ),
    ] {
        let path = dir.write(name, mutated)?;
        let out = run_fss(&validate_args(&path))?;
        assert_refused(&out, "ERR-SITE-SCHEMA-001", &canaries)?;
        diag_bytes.extend_from_slice(&out.stdout);
    }

    // 5. Duplicate JSON object key fails closed at strict JSON parser boundary (ERR-SITE-JSON-001).
    let dup_key = dir.write(
        "duplicate-key.json",
        SITE_MANIFEST.replacen(
            "\"generation\": 1,",
            "\"generation\": 1, \"generation\": 2,",
            1,
        ),
    )?;
    let out = run_fss(&validate_args(&dup_key))?;
    assert_refused(&out, "ERR-SITE-JSON-001", &canaries)?;
    diag_bytes.extend_from_slice(&out.stdout);

    emit_caplog(
        "vit001_malformed_bounds_and_unknown_field_secret_refusals",
        "op:vit001:site-validate-refusals",
        ContentDigest::sha256(SITE_MANIFEST.as_bytes()),
        ContentDigest::sha256(&diag_bytes),
        ContentDigest::sha256(b"vit001:zero-secret-leaks"),
        9,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit001_stale_manifest_duplicate_and_source_mismatch_refusals() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("stale-dup-mismatch")?;
    let valid_manifest = dir.write("manifest.json", SITE_MANIFEST)?;
    let mut diag_bytes = Vec::new();

    // 1. Duplicate source_id -> ERR-SITE-DUPLICATE-001.
    let dup_source = dir.write(
        "dup-source.json",
        SITE_MANIFEST.replacen("\"source:back\"", "\"source:front\"", 1),
    )?;
    let out = run_fss(&validate_args(&dup_source))?;
    assert_refused(&out, "ERR-SITE-DUPLICATE-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 2. Duplicate zone_id -> ERR-SITE-DUPLICATE-001.
    let dup_zone_json = SITE_MANIFEST.replacen(
        "\"zones\": []",
        r#""zones":[{"zone_id":"z:queue","kind":"queue","vertices":[[100000,100000],[200000,100000],[200000,200000]]},{"zone_id":"z:queue","kind":"door","vertices":[[300000,300000],[400000,300000],[400000,400000]]}]"#,
        1,
    );
    let dup_zone = dir.write("dup-zone.json", dup_zone_json)?;
    let out = run_fss(&validate_args(&dup_zone))?;
    assert_refused(&out, "ERR-SITE-DUPLICATE-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 3. Duplicate probe receipt for same source -> ERR-SITE-DUPLICATE-001.
    let dup_probe = dir.write(
        "dup-probe.json",
        SITE_PROBES.replacen("\"source:back\"", "\"source:front\"", 1),
    )?;
    let out = run_fss(&plan_args(&dir, &valid_manifest, &dup_probe))?;
    assert_refused(&out, "ERR-SITE-DUPLICATE-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 4. Stale manifest digest in probe receipt: sans-IO refuses StaleManifest
    // (ERR-SITE-STALE-MANIFEST-001) and CLI `fss site plan` fails closed (ERR-SITE-PLAN-001).
    let parsed_manifest = parse_manifest(SITE_MANIFEST.as_bytes())?;
    let stale_digest = ContentDigest::sha256(b"stale-previous-manifest").to_text();
    let stale_json = SITE_PROBES.replacen(
        "sha256:c93f2ba998e9df18a00b7489355e5e7ff0e7edc2d7b45d344fc9402550df8a2e",
        &stale_digest,
        1,
    );
    let stale_parsed = parse_probe_receipts(stale_json.as_bytes())?;
    assert_eq!(
        stale_parsed[0].validate_for(&parsed_manifest),
        Err(SiteError::StaleManifest)
    );
    assert_eq!(
        SiteError::StaleManifest.code(),
        "ERR-SITE-STALE-MANIFEST-001"
    );
    let stale_probe = dir.write("stale-probe.json", stale_json)?;
    let out = run_fss(&plan_args(&dir, &valid_manifest, &stale_probe))?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    // 5. Mismatched source_generation in probe receipt: sans-IO refuses SourceMismatch
    // (ERR-SITE-SOURCE-MISMATCH-001) and CLI `fss site plan` fails closed (ERR-SITE-PLAN-001).
    let gen_mismatch_json =
        SITE_PROBES.replacen("\"source_generation\": 1", "\"source_generation\": 2", 1);
    let mismatch_parsed = parse_probe_receipts(gen_mismatch_json.as_bytes())?;
    assert_eq!(
        mismatch_parsed[0].validate_for(&parsed_manifest),
        Err(SiteError::SourceMismatch)
    );
    assert_eq!(
        SiteError::SourceMismatch.code(),
        "ERR-SITE-SOURCE-MISMATCH-001"
    );
    let gen_mismatch_probe = dir.write("gen-mismatch-probe.json", gen_mismatch_json)?;
    let out = run_fss(&plan_args(&dir, &valid_manifest, &gen_mismatch_probe))?;
    assert_refused(&out, "ERR-SITE-PLAN-001", &[])?;
    diag_bytes.extend_from_slice(&out.stdout);

    assert!(!dir.0.join("archive-not-created").exists());
    assert!(!dir.0.join("pins-not-created").exists());

    emit_caplog(
        "vit001_stale_manifest_duplicate_and_source_mismatch_refusals",
        "op:vit001:site-refusal-matrix",
        ContentDigest::sha256(SITE_PROBES.as_bytes()),
        ContentDigest::sha256(&diag_bytes),
        ContentDigest::sha256(b"vit001:stale-dup-mismatch"),
        5,
        start.elapsed().as_millis(),
    );
    Ok(())
}

#[test]
fn vit001_payment_zone_mask_and_all_source_kinds() -> TestResult {
    let start = Instant::now();
    let dir = TempDir::new("all-kinds")?;
    let nonexistent_cred = dir.0.join("cred-file-never-opened");
    let cred_str = string(nonexistent_cred.to_str().ok_or("non-UTF-8 tempdir path")?);

    let full_manifest = format!(
        r#"{{
  "schema": "fss.site_camera_manifest.v1",
  "site_id": "site:vittles-store-42",
  "generation": 2,
  "network_route": "vpn",
  "sources": [
    {{
      "source_id": "source:rtsp-register",
      "generation": 1,
      "kind": "rtsp",
      "peer": "192.0.2.20:554",
      "authority": "cam-reg.store:554",
      "presentation": "/live/sub",
      "control_root": "/live",
      "stream_role": "sub",
      "authentication": {{
        "credential_file": {cred_str},
        "realm": "store-realm",
        "legacy_md5": false,
        "legacy_no_qop": false
      }},
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:store-42:v1",
      "zones": [
        {{"zone_id": "z:queue", "kind": "queue", "vertices": [[10000,10000],[200000,10000],[200000,200000],[10000,200000]]}},
        {{"zone_id": "z:register", "kind": "register", "vertices": [[250000,10000],[450000,10000],[450000,200000],[250000,200000]]}},
        {{"zone_id": "z:payment", "kind": "payment", "vertices": [[500000,500000],[700000,500000],[700000,700000],[500000,700000]]}}
      ],
      "payment_masks": [
        {{"x": 450000, "y": 450000, "width": 300000, "height": 300000}}
      ],
      "max_connections": 2,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }},
    {{
      "source_id": "source:onvif-door",
      "generation": 1,
      "kind": "onvif",
      "peer": "192.0.2.21:80",
      "authority": "cam-door.store:80",
      "onvif_service_path": "/onvif/device_service",
      "stream_role": "main",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:store-42:v1",
      "zones": [
        {{"zone_id": "z:door", "kind": "door", "vertices": [[100000,100000],[300000,100000],[300000,300000]]}}
      ],
      "payment_masks": [],
      "max_connections": 1,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }},
    {{
      "source_id": "source:unifi-lane",
      "generation": 1,
      "kind": "unifi_protect",
      "peer": "192.0.2.22:7447",
      "authority": "console.store:7447",
      "unifi_camera_id": "unifi:cam-lane-1",
      "stream_role": "sub",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:store-42:v1",
      "zones": [
        {{"zone_id": "z:lane-order", "kind": "lane_order", "vertices": [[10000,500000],[200000,500000],[200000,900000]]}}
      ],
      "payment_masks": [],
      "max_connections": 1,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }},
    {{
      "source_id": "source:nvr-ch4",
      "generation": 1,
      "kind": "nvr_channel",
      "peer": "192.0.2.23:554",
      "authority": "nvr.store:554",
      "presentation": "/LiveChannel/3/media.smp",
      "control_root": "/LiveChannel/3",
      "stream_role": "sub",
      "authentication": null,
      "retention_class": "ordinary",
      "rights_verdict_ref": "fldt:rights:store-42:v1",
      "zones": [],
      "payment_masks": [],
      "max_connections": 4,
      "owner_authorized": true,
      "plaintext": true,
      "retain_originals": true
    }}
  ]
}}"#
    );

    let ok_path = dir.write("all-kinds.json", &full_manifest)?;
    let out = run_fss(&validate_args(&ok_path))?;
    let validated = parse_good_json(&out)?;
    assert_eq!(text(&validated, "schema")?, "fss.site_validation.v1");
    assert_eq!(field(&validated, "source_count")?.integer(), Some(4));
    assert!(!boolean(&validated, "credentials_read")?);
    assert!(
        !nonexistent_cred.exists(),
        "validator created credential file"
    );

    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    for item in field(&validated, "sources")?
        .array()
        .ok_or("sources array")?
    {
        kinds.insert(
            text(item, "source_id")?.to_owned(),
            text(item, "kind")?.to_owned(),
        );
    }
    assert_eq!(
        kinds.get("source:rtsp-register").map(String::as_str),
        Some("rtsp")
    );
    assert_eq!(
        kinds.get("source:onvif-door").map(String::as_str),
        Some("onvif")
    );
    assert_eq!(
        kinds.get("source:unifi-lane").map(String::as_str),
        Some("unifi_protect")
    );
    assert_eq!(
        kinds.get("source:nvr-ch4").map(String::as_str),
        Some("nvr_channel")
    );

    // Out-of-bounds payment mask (x + width > 1_000_000) and self-intersecting zone polygon MUST fail closed.
    let oob_mask = full_manifest.replacen(
        r#"{"x": 450000, "y": 450000, "width": 300000, "height": 300000}"#,
        r#"{"x": 900000, "y": 450000, "width": 200000, "height": 300000}"#,
        1,
    );
    let oob_path = dir.write("oob-mask.json", oob_mask)?;
    let bad_mask_out = run_fss(&validate_args(&oob_path))?;
    assert_refused(
        &bad_mask_out,
        "ERR-SITE-SCHEMA-001",
        &["cred-file-never-opened"],
    )?;

    let bowtie_zone = full_manifest.replacen(
        "[[10000,10000],[200000,10000],[200000,200000],[10000,200000]]",
        "[[10000,10000],[200000,200000],[200000,10000],[10000,200000]]",
        1,
    );
    let bowtie_path = dir.write("bowtie-zone.json", bowtie_zone)?;
    let bad_poly_out = run_fss(&validate_args(&bowtie_path))?;
    assert_refused(
        &bad_poly_out,
        "ERR-SITE-SCHEMA-001",
        &["cred-file-never-opened"],
    )?;

    let parsed = parse_manifest(full_manifest.as_bytes())?;
    emit_caplog(
        "vit001_payment_zone_mask_and_all_source_kinds",
        "op:vit001:site-validate-all-kinds",
        ContentDigest::sha256(full_manifest.as_bytes()),
        ContentDigest::sha256(&out.stdout),
        parsed.digest()?,
        6,
        start.elapsed().as_millis(),
    );
    Ok(())
}
