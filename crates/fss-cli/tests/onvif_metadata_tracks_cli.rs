#![forbid(unsafe_code)]
//! Actual-process source import -> bounded vendor-tracklet JSON, privacy and refusal contracts.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use fss_core::{
    BudgetVector, ContentDigest, ContextAuthority, EffectIntent, EffectState, IdempotencyKey,
    ObligationId, OperationId, RootAuthoritySpec, TimestampNs,
    json_input::{Value, parse},
};

use fss_reference::{ReferenceDeployment, ReplayCx};

type Test<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const SITE: &str = "site:onvif-tracks-cli";
const PRIVATE_MODULE: &str = "private\"module\\canary";
const PRIVATE_OBJECT: &str = "8675309";

struct Directory(PathBuf);
impl Directory {
    fn new(label: &str) -> Test<Self> {
        for attempt in 0..64 {
            let path = std::env::temp_dir().join(format!(
                "fss-tracks-cli-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err("owned fixture-directory capacity".into())
    }
    fn root(&self) -> PathBuf {
        self.0.join("deployment")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn binary() -> Test<PathBuf> {
    std::env::var_os("FSS_ONVIF_METADATA_BIN")
        .or_else(|| {
            option_env!("CARGO_BIN_EXE_fss").map(|f| {
                fss_cli::multicall::test_shim_path(f, "fss-onvif-metadata").into_os_string()
            })
        })
        .map(PathBuf::from)
        .ok_or_else(|| "missing metadata binary; set FSS_ONVIF_METADATA_BIN".into())
}
fn read_output(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(2 * 1024 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err(io::Error::other("fixture output exceeded bound"));
    }
    Ok(bytes)
}
fn run(args: &[OsString]) -> Test<Output> {
    let mut child = Command::new(binary()?)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().ok_or("stdout pipe")?;
    let stderr = child.stderr.take().ok_or("stderr pipe")?;
    thread::scope(|scope| {
        let stdout = scope.spawn(move || read_output(stdout));
        let stderr = scope.spawn(move || read_output(stderr));
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(2)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("tracklet fixture command timed out".into());
                }
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error.into());
                }
            }
        };
        Ok(Output {
            status,
            stdout: stdout.join().map_err(|_| "stdout thread")??,
            stderr: stderr.join().map_err(|_| "stderr thread")??,
        })
    })
}
fn success(output: Output) -> Test<String> {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}
fn line<'a>(output: &'a str, field: &str) -> Test<&'a str> {
    output
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(name, value)| (name == field).then_some(value))
        .ok_or_else(|| format!("missing {field}").into())
}
fn field<'a>(value: &'a Value, name: &str) -> Test<&'a Value> {
    value
        .object()
        .and_then(|object| object.get(name))
        .ok_or_else(|| format!("missing JSON field {name}").into())
}
fn list<'a>(value: &'a Value, name: &str) -> Test<&'a [Value]> {
    field(value, name)?
        .array()
        .ok_or_else(|| format!("not an array: {name}").into())
}
fn xml(seconds: &[u8]) -> Vec<u8> {
    let frames: String = seconds.iter().map(|second| format!(r#"<t:Frame UtcTime="2026-10-28T00:00:{second:02}Z" Source="private&quot;module\canary"><t:Object ObjectId="8675309"/></t:Frame>"#)).collect();
    format!(r#"<t:MetadataStream xmlns:t="http://www.onvif.org/ver10/schema"><t:VideoAnalytics>{frames}</t:VideoAnalytics></t:MetadataStream>"#).into_bytes()
}
fn import_args(root: &Path, input: &Path, rtp: bool) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        if rtp { "import-rtp" } else { "import" }.into(),
        "--root".into(),
        root.into(),
        "--site".into(),
        SITE.into(),
        "--input".into(),
        input.into(),
        "--sensor".into(),
        "sensor:front".into(),
        "--device-generation".into(),
        ContentDigest::sha256(b"device").to_text().into(),
        "--profile-generation".into(),
        ContentDigest::sha256(b"profile").to_text().into(),
        "--profile".into(),
        "private-profile-canary".into(),
        "--received-start-ns".into(),
        "100".into(),
        "--received-end-ns".into(),
        "110".into(),
    ];
    if rtp {
        args.extend(
            [
                "--ingress",
                "17",
                "--stream-generation",
                "3",
                "--ssrc",
                "42",
                "--payload-type",
                "107",
            ]
            .into_iter()
            .map(Into::into),
        );
    }
    args
}
fn tracks_args(root: &Path, source_flag: &str, receipt: &str) -> Test<Vec<OsString>> {
    Ok(vec![
        "tracks".into(),
        "--root".into(),
        root.into(),
        "--site".into(),
        SITE.into(),
        source_flag.into(),
        format!(
            "{}@{}",
            line(receipt, "import_identity")?,
            line(receipt, "publication_root")?
        )
        .into(),
    ])
}
fn packet(sequence: u16, marker: bool, payload: &[u8]) -> Vec<u8> {
    let mut result = vec![0x80, 107 | if marker { 0x80 } else { 0 }];
    result.extend_from_slice(&sequence.to_be_bytes());
    result.extend_from_slice(&(sequence as u32 * 1000).to_be_bytes());
    result.extend_from_slice(&42_u32.to_be_bytes());
    result.extend_from_slice(payload);
    result
}
fn dump(documents: &[Vec<u8>]) -> Vec<u8> {
    let mut result = b"#!rtpplay1.0 192.0.2.1/5004\n".to_vec();
    result.extend_from_slice(&[0; 16]);
    let mut packets = vec![
        packet(100, false, b"unknown"),
        packet(101, true, b"boundary"),
    ];
    for (index, xml) in documents.iter().enumerate() {
        packets.push(packet(102 + index as u16, true, xml));
    }
    for (index, packet) in packets.iter().enumerate() {
        result.extend_from_slice(&((packet.len() + 8) as u16).to_be_bytes());
        result.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        result.extend_from_slice(&(index as u32).to_be_bytes());
        result.extend_from_slice(packet);
    }
    result
}

#[test]
fn xml_import_to_tracks_is_private_by_default_and_explicit_values_are_json_escaped() -> Test {
    let directory = Directory::new("xml")?;
    let input = directory.0.join("source.xml");
    fs::write(&input, xml(&[0, 1]))?;
    let receipt = success(run(&import_args(&directory.root(), &input, false))?)?;
    fs::remove_file(input)?;
    let args = tracks_args(&directory.root(), "--xml-source", &receipt)?;
    let hidden_text = success(run(&args)?)?;
    assert!(!hidden_text.contains("private"));
    assert!(!hidden_text.contains(PRIVATE_OBJECT));
    assert!(!hidden_text.contains("2026-10-28"));
    let hidden = parse(&hidden_text)?;
    assert_eq!(
        field(&hidden, "schema")?.text(),
        Some("fss.onvif_vendor_tracklets_report.v2")
    );
    assert_eq!(field(&hidden, "provenance")?.text(), Some("derived"));
    assert_eq!(
        field(&hidden, "source_provenance")?.text(),
        Some("vendor_claimed")
    );
    immutable_accounting(&hidden)?;
    assert_eq!(list(&hidden, "frames")?.len(), 2);
    assert_eq!(list(&hidden, "tracklets")?.len(), 1);
    assert_eq!(
        field(&list(&hidden, "occurrences")?[0], "values")?,
        &Value::Null
    );
    let mut revealed_args = args.clone();
    revealed_args.extend(["--include-values".into(), "yes".into()]);
    let revealed = parse(&success(run(&revealed_args)?)?)?;
    let values = field(&list(&revealed, "occurrences")?[0], "values")?;
    assert_eq!(
        field(values, "vendor_object_id")?.text(),
        Some(PRIVATE_OBJECT)
    );
    assert_eq!(field(values, "module_source")?.text(), Some(PRIVATE_MODULE));
    assert_eq!(
        field(&hidden, "snapshot_digest")?,
        field(&revealed, "snapshot_digest")?
    );
    assert_eq!(
        field(&hidden, "report_digest")?,
        field(&revealed, "report_digest")?
    );
    assert_eq!(success(run(&args)?)?, hidden_text);
    let source = &list(&hidden, "sources")?[0];
    assert_eq!(
        field(source, "identity")?.text(),
        Some(line(&receipt, "import_identity")?)
    );
    assert_eq!(
        field(source, "root")?.text(),
        Some(line(&receipt, "publication_root")?)
    );
    Ok(())
}

#[test]
fn rtp_import_to_tracks_keeps_document_custody_and_cross_document_vendor_run() -> Test {
    let directory = Directory::new("rtp")?;
    let input = directory.0.join("source.rtpdump");
    let docs = [xml(&[0]), xml(&[1])];
    fs::write(&input, dump(&docs))?;
    let receipt = success(run(&import_args(&directory.root(), &input, true))?)?;
    fs::remove_file(input)?;
    let report = parse(&success(run(&tracks_args(
        &directory.root(),
        "--rtp-source",
        &receipt,
    )?)?)?)?;
    assert_eq!(list(&report, "tracklets")?.len(), 1);
    let frames = list(&report, "frames")?;
    assert_eq!(frames.len(), 2);
    for (index, frame) in frames.iter().enumerate() {
        assert_eq!(
            field(frame, "document_index")?.integer(),
            Some(index as i128)
        );
        assert_eq!(
            field(frame, "source_digest")?.text(),
            Some(ContentDigest::sha256(&docs[index]).to_text().as_str())
        );
    }
    Ok(())
}

#[test]
fn required_root_duplicate_source_and_tiny_budget_refuse_without_partial_json() -> Test {
    let directory = Directory::new("refusal")?;
    let input = directory.0.join("source.xml");
    fs::write(&input, xml(&[0, 1]))?;
    let receipt = success(run(&import_args(&directory.root(), &input, false))?)?;
    let base = tracks_args(&directory.root(), "--xml-source", &receipt)?;
    let mut unpinned = base.clone();
    unpinned[6] = line(&receipt, "import_identity")?.into();
    let mut duplicated = base.clone();
    duplicated.extend(["--rtp-source".into(), base[6].clone()]);
    let mut limited = base.clone();
    limited.extend(["--max-read-bytes".into(), "1".into()]);
    let mut metadata_bytes = base.clone();
    metadata_bytes.extend(["--max-deployment-read-bytes".into(), "1".into()]);
    let mut metadata_attempts = base.clone();
    metadata_attempts.extend(["--max-deployment-read-attempts".into(), "1".into()]);
    for args in [
        unpinned,
        duplicated,
        limited,
        metadata_bytes,
        metadata_attempts,
    ] {
        let output = run(&args)?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(PRIVATE_OBJECT));
    }
    let missing = directory.0.join("missing");
    let mut args = base;
    args[2] = missing.as_os_str().into();
    let output = run(&args)?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!missing.exists());
    Ok(())
}

fn lifecycle_document(frames: &[bool]) -> Vec<u8> {
    let frames: String = frames.iter().map(|renamed| {
        if *renamed {
            format!(r#"<t:Frame UtcTime="2026-10-28T00:00:01Z" Source="private&quot;module\canary"><t:Object ObjectId="8675310"/><t:ObjectTree><t:Rename><t:from ObjectId="{PRIVATE_OBJECT}"/><t:to ObjectId="8675310"/></t:Rename></t:ObjectTree></t:Frame>"#)
        } else {
            format!(r#"<t:Frame UtcTime="2026-10-28T00:00:00Z" Source="private&quot;module\canary"><t:Object ObjectId="{PRIVATE_OBJECT}"/></t:Frame>"#)
        }
    }).collect();
    format!(r#"<t:MetadataStream xmlns:t="http://www.onvif.org/ver10/schema"><t:VideoAnalytics>{frames}</t:VideoAnalytics></t:MetadataStream>"#).into_bytes()
}
fn lifecycle_args(root: &Path, source_flag: &str, receipt: &str) -> Test<Vec<OsString>> {
    let mut args = tracks_args(root, source_flag, receipt)?;
    args[0] = "lifecycle".into();
    Ok(args)
}

#[test]
fn lifecycle_xml_explains_original_runs_without_relabeling_or_default_disclosure() -> Test {
    let directory = Directory::new("lifecycle-xml")?;
    let input = directory.0.join("source.xml");
    fs::write(&input, lifecycle_document(&[false, true]))?;
    let receipt = success(run(&import_args(&directory.root(), &input, false))?)?;
    fs::remove_file(input)?;
    let original = parse(&success(run(&tracks_args(
        &directory.root(),
        "--xml-source",
        &receipt,
    )?)?)?)?;
    let args = lifecycle_args(&directory.root(), "--xml-source", &receipt)?;
    let hidden_text = success(run(&args)?)?;
    assert!(!hidden_text.contains("private"));
    assert!(!hidden_text.contains(PRIVATE_OBJECT));
    assert!(!hidden_text.contains("8675310"));
    assert!(!hidden_text.contains("2026-10-28"));
    let hidden = parse(&hidden_text)?;
    assert_eq!(
        field(&hidden, "schema")?.text(),
        Some("fss.onvif_vendor_lifecycle_report.v2")
    );
    let tracks = field(&hidden, "tracklets")?;
    assert_eq!(
        field(tracks, "report_digest")?,
        field(&original, "report_digest")?
    );
    for name in ["frames", "occurrences", "tracklets"] {
        assert_eq!(field(tracks, name)?, field(&original, name)?);
    }
    let analysis = field(&hidden, "analysis")?;
    assert_eq!(
        field(analysis, "tracklet_report_digest")?,
        field(tracks, "report_digest")?
    );
    assert_eq!(list(analysis, "frames")?.len(), 2);
    let operations = list(analysis, "operations")?;
    assert_eq!(operations.len(), 1);
    assert_eq!(field(&operations[0], "kind")?.text(), Some("rename"));
    assert_eq!(field(&operations[0], "state")?.text(), Some("observed"));
    let from = &list(&operations[0], "from")?[0];
    let from_observation = &list(from, "observations")?[0];
    assert_eq!(
        field(from_observation, "basis")?.text(),
        Some("previous_module_frame")
    );
    assert_eq!(
        field(from_observation, "occurrence_identity")?,
        field(&list(tracks, "occurrences")?[0], "identity")?
    );
    assert_eq!(field(field(from, "reference")?, "values")?, &Value::Null);
    let documents = list(&hidden, "documents")?;
    assert_eq!(documents.len(), 1);
    assert_eq!(field(&documents[0], "state")?.text(), Some("parsed"));
    assert_eq!(field(&documents[0], "frames")?.integer(), Some(2));

    let mut revealed_args = args.clone();
    revealed_args.extend(["--include-values".into(), "yes".into()]);
    let revealed = parse(&success(run(&revealed_args)?)?)?;
    let revealed_analysis = field(&revealed, "analysis")?;
    let revealed_from = &list(&list(revealed_analysis, "operations")?[0], "from")?[0];
    assert_eq!(
        field(
            field(field(revealed_from, "reference")?, "values")?,
            "object_id"
        )?
        .text(),
        Some(PRIVATE_OBJECT)
    );
    assert_eq!(
        field(&hidden, "snapshot_digest")?,
        field(&revealed, "snapshot_digest")?
    );
    assert_eq!(
        field(analysis, "report_digest")?,
        field(revealed_analysis, "report_digest")?
    );
    assert_eq!(success(run(&args)?)?, hidden_text);
    Ok(())
}

#[test]
fn lifecycle_rtp_keeps_rejected_and_empty_documents_with_exact_original_handles() -> Test {
    let directory = Directory::new("lifecycle-rtp")?;
    let input = directory.0.join("source.rtpdump");
    let documents = [
        lifecycle_document(&[false]),
        lifecycle_document(&[true]),
        b"<invalid/>".to_vec(),
        lifecycle_document(&[]),
    ];
    fs::write(&input, dump(&documents))?;
    // The rejected XML is retained with its exact source, so this import commits
    // durably but reports incomplete processing with the documented partial exit.
    let imported = run(&import_args(&directory.root(), &input, true))?;
    assert_eq!(
        imported.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&imported.stdout),
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(imported.stderr.is_empty());
    let receipt = String::from_utf8(imported.stdout)?;
    for (name, expected) in [
        ("operation", "import-rtp"),
        ("durable_publication", "true"),
        ("processing_complete", "false"),
        ("replay_processing_complete", "false"),
        ("complete_documents", "4"),
        ("usable_documents", "3"),
        ("rejected_documents", "1"),
        ("unprocessed_source", "false"),
        ("document.2.xml_accepted", "false"),
        ("document.2.parse_error", "unexpected_xml_response"),
    ] {
        assert_eq!(line(&receipt, name)?, expected, "{name}");
    }
    fs::remove_file(input)?;
    let report = parse(&success(run(&lifecycle_args(
        &directory.root(),
        "--rtp-source",
        &receipt,
    )?)?)?)?;
    let receipts = list(&report, "documents")?;
    assert_eq!(receipts.len(), 4);
    for (index, expected) in ["parsed", "parsed", "rejected_xml", "parsed_empty"]
        .iter()
        .enumerate()
    {
        assert_eq!(field(&receipts[index], "state")?.text(), Some(*expected));
        assert_eq!(
            field(&receipts[index], "document_index")?.integer(),
            Some(index as i128)
        );
        assert_eq!(
            field(&receipts[index], "source_digest")?.text(),
            Some(ContentDigest::sha256(&documents[index]).to_text().as_str())
        );
    }
    let analysis = field(&report, "analysis")?;
    assert_eq!(list(analysis, "frames")?.len(), 2);
    assert_eq!(list(analysis, "operations")?.len(), 1);
    let original_frames = list(field(&report, "tracklets")?, "frames")?;
    for (index, frame) in list(analysis, "frames")?.iter().enumerate() {
        for name in [
            "source_identity",
            "source_root",
            "source_digest",
            "frame_digest",
            "document_index",
            "frame_index",
        ] {
            assert_eq!(field(frame, name)?, field(&original_frames[index], name)?);
        }
    }
    Ok(())
}

#[test]
fn lifecycle_preserves_frozen_v1_and_refuses_limits_or_missing_store_without_json() -> Test {
    let directory = Directory::new("lifecycle-v1")?;
    let input = directory.0.join("source.xml");
    fs::write(&input, lifecycle_document(&[false, true]))?;
    let mut import = import_args(&directory.root(), &input, false);
    import.extend(["--interpretation".into(), "events-v1".into()]);
    let receipt = success(run(&import)?)?;
    let args = lifecycle_args(&directory.root(), "--xml-source", &receipt)?;
    let report = parse(&success(run(&args)?)?)?;
    assert_eq!(
        field(&list(&report, "documents")?[0], "state")?.text(),
        Some("frozen_events_v1")
    );
    assert!(list(field(&report, "analysis")?, "frames")?.is_empty());
    assert!(list(field(&report, "analysis")?, "operations")?.is_empty());
    assert!(list(field(&report, "tracklets")?, "occurrences")?.is_empty());
    for extra in [
        ["--max-read-bytes", "1"],
        ["--max-deployment-read-bytes", "1"],
        ["--max-deployment-read-attempts", "1"],
        ["--max-analysis-work", "2000000"],
        ["--max-work-units", "10000000"],
    ] {
        let mut limited = args.clone();
        limited.extend(extra.into_iter().map(OsString::from));
        let output = run(&limited)?;
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains(PRIVATE_OBJECT));
    }
    let missing = directory.0.join("missing-lifecycle");
    let mut absent = args;
    absent[2] = missing.as_os_str().into();
    let output = run(&absent)?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!missing.exists());
    Ok(())
}

fn immutable_accounting(tracks: &Value) -> Test {
    assert_eq!(
        field(tracks, "read_owner")?.text(),
        Some("fss.onvif_native_immutable_read.v1")
    );
    let usage = field(tracks, "usage")?;
    let limits = field(tracks, "limits")?;
    assert_eq!(field(usage, "source_validation_passes")?.integer(), Some(2));
    assert_eq!(field(usage, "publisher_opened")?.boolean(), Some(false));
    assert_eq!(field(usage, "recovery_performed")?.boolean(), Some(false));
    for (used, maximum) in [
        ("source_read_bytes", "max_source_read_bytes"),
        ("peak_reserved_source_read_bytes", "max_source_read_bytes"),
        ("source_io_calls", "max_source_io_calls"),
        ("deployment_read_bytes", "max_deployment_read_bytes"),
        ("deployment_read_attempts", "max_deployment_read_attempts"),
    ] {
        let used = field(usage, used)?.integer().ok_or("usage integer")?;
        let maximum = field(limits, maximum)?.integer().ok_or("limit integer")?;
        assert!(used > 0 && used <= maximum);
    }
    Ok(())
}

fn immutable_tree(root: &Path) -> Test<BTreeMap<PathBuf, Option<Vec<u8>>>> {
    fn visit(root: &Path, path: &Path, entries: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) -> Test {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let path = entry.path();
            let relative = path.strip_prefix(root)?.to_path_buf();
            if entry.file_type()?.is_dir() {
                entries.insert(relative, None);
                visit(root, &path, entries)?;
            } else {
                entries.insert(relative, Some(fs::read(path)?));
            }
        }
        Ok(())
    }
    let mut entries = BTreeMap::new();
    visit(root, root, &mut entries)?;
    Ok(entries)
}

fn writer_context(root: &Path) -> Test<ReplayCx> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:onvif-cli-writer".into(),
        operation_id: OperationId::parse("operation:onvif-cli-writer")?,
        principal: "principal:onvif-cli-writer".into(),
        capabilities: vec![fss_reference::ADP_REPLAY_ROW_ID.into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::builder()
            .bytes(128 * 1024 * 1024)
            .storage_operations(16_384)
            .build()?,
        privacy_scope: "privacy:fixture".into(),
        retention_scope: "retention:fixture".into(),
        anchor_universe: ContentDigest::sha256(SITE.as_bytes()),
        generation: 1,
    })?;
    Ok(ReplayCx::from_context_authority_read_only(
        &authority, root,
    )?)
}

#[test]
fn native_tracks_and_lifecycle_run_while_writer_and_unreconciled_effects_are_live() -> Test {
    let directory = Directory::new("immutable-live-writer")?;
    let input = directory.0.join("source.xml");
    let seconds: Vec<u8> = (0..40).collect();
    fs::write(&input, xml(&seconds))?;
    let root = directory.root();
    let receipt = success(run(&import_args(&root, &input, false))?)?;
    fs::remove_file(input)?;
    let track_args = tracks_args(&root, "--xml-source", &receipt)?;
    let life_args = lifecycle_args(&root, "--xml-source", &receipt)?;
    let original_tracks = parse(&success(run(&track_args)?)?)?;
    let original_lifecycle = parse(&success(run(&life_args)?)?)?;
    assert!(list(&original_tracks, "frames")?.len() > 32);
    let writer_cx = writer_context(&root)?;
    let mut writer = ReferenceDeployment::open(&root, SITE, &writer_cx)?;
    for (label, committed) in [("prepared", false), ("committed", true)] {
        let intent = EffectIntent::new(
            OperationId::parse(format!("operation:onvif-cli:{label}"))?,
            IdempotencyKey::parse(format!("idempotency:onvif-cli:{label}"))?,
            "fixture:notification",
            ContentDigest::sha256(label.as_bytes()),
            ContentDigest::sha256(b"immutable native query authority"),
        )?;
        writer.effects_mut().prepare(
            intent.clone(),
            ObligationId::parse(format!("obligation:onvif-cli:{label}"))?,
            "fixture notification observed",
            TimestampNs(1),
        )?;
        if committed {
            writer.effects_mut().transition(
                &intent.operation_id,
                EffectState::Committed,
                TimestampNs(2),
                None,
                None,
            )?;
        }
    }
    let before = immutable_tree(&root)?;
    for (args, lifecycle) in [(track_args, false), (life_args, true)] {
        let rendered = success(run(&args)?)?;
        assert!(!rendered.contains(PRIVATE_OBJECT));
        assert!(!rendered.contains("private"));
        let report = parse(&rendered)?;
        let tracks = if lifecycle {
            assert_eq!(
                field(&report, "analysis")?,
                field(&original_lifecycle, "analysis")?
            );
            assert_eq!(
                field(&report, "documents")?,
                field(&original_lifecycle, "documents")?
            );
            field(&report, "tracklets")?
        } else {
            &report
        };
        for name in [
            "report_digest",
            "sources",
            "frames",
            "occurrences",
            "tracklets",
        ] {
            assert_eq!(field(tracks, name)?, field(&original_tracks, name)?);
        }
        immutable_accounting(tracks)?;
        assert_eq!(immutable_tree(&root)?, before);
    }
    assert_eq!(writer.effects().operations().count(), 2);
    Ok(())
}

#[test]
fn native_tracks_and_lifecycle_refuse_incomplete_journals_without_repair_or_json() -> Test {
    for journal in ["ledger/journal.fssj", "effects/journal.fssj"] {
        for missing in [false, true] {
            let directory = Directory::new(&format!(
                "immutable-{}-{missing}",
                journal.replace('/', "-")
            ))?;
            let input = directory.0.join("source.xml");
            fs::write(&input, xml(&[0, 1]))?;
            let root = directory.root();
            let receipt = success(run(&import_args(&root, &input, false))?)?;
            let path = root.join(journal);
            if missing {
                fs::remove_file(&path)?;
            } else {
                fs::OpenOptions::new()
                    .append(true)
                    .open(&path)?
                    .write_all(b"FSS")?;
            }
            let before = immutable_tree(&root)?;
            for args in [
                tracks_args(&root, "--xml-source", &receipt)?,
                lifecycle_args(&root, "--xml-source", &receipt)?,
            ] {
                let output = run(&args)?;
                assert!(!output.status.success());
                assert!(output.stdout.is_empty());
                assert!(!String::from_utf8_lossy(&output.stderr).contains(PRIVATE_OBJECT));
                assert_eq!(immutable_tree(&root)?, before);
            }
        }
    }
    Ok(())
}
