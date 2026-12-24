#![forbid(unsafe_code)]
#![cfg(all(
    any(target_os = "linux", target_os = "macos"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
//! Real-process recovery of committed evidence, with explicit custody and an independent pin.

#[path = "../src/custody_review/fixture.rs"]
mod fixture;

use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use fixture::{Fixture, TestResult, inventory};
use fss_cli::json_input::{self, Value};
use fss_core::{ContentDigest, ObjectId};
use fss_publication::SlotName;
use fss_reference::deployment_backup::{
    BACKUP_MANIFEST_FILENAME, BACKUP_PAYLOAD_DIRECTORY, BACKUP_PROFILE, BackupLimits,
    BackupManifest, FAMILY_RESTORE_FENCE, RESTORE_FENCE_OBJECT_ID, RESTORE_INCOMPLETE_FILENAME,
};
use fss_reference::{
    DeploymentLimits, ReferenceDeployment, ReferencePolicyAction, ReferencePolicyDecision,
};

fn arguments(
    action: &str,
    root: Option<&Path>,
    bundle: Option<&Path>,
    expected: Option<&str>,
) -> Vec<OsString> {
    let mut result = vec![action.into(), "--allow-originals".into()];
    for (option, path) in [("--root", root), ("--bundle", bundle)] {
        if let Some(path) = path {
            result.extend([option.into(), path.as_os_str().to_owned()]);
        }
    }
    if let Some(expected) = expected {
        result.extend(["--expect".into(), expected.into()]);
    }
    result
}

fn run(directory: &Path, arguments: &[OsString]) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-backup",
    ))
    .current_dir(directory)
    .args(arguments)
    .output()?)
}

fn field<'a>(value: &'a Value, name: &str) -> TestResult<&'a Value> {
    value
        .object()
        .and_then(|fields| fields.get(name))
        .ok_or_else(|| format!("missing report field {name}").into())
}

fn report(output: &Output) -> TestResult<Value> {
    report_with_limit(output, 16 * 1024)
}

fn agent_report(output: &Output) -> TestResult<Value> {
    report_with_limit(output, 1024 * 1024)
}

fn report_with_limit(output: &Output, limit: usize) -> TestResult<Value> {
    assert!(
        output.stderr.is_empty(),
        "backup must emit one complete JSON report"
    );
    assert!(
        output.stdout.len() <= limit,
        "backup report exceeded its bound"
    );
    let text = std::str::from_utf8(&output.stdout)?;
    for original in [fixture::SOURCE, fixture::COUNTER] {
        assert!(
            !text.contains(std::str::from_utf8(original)?),
            "original evidence leaked"
        );
    }
    let value = json_input::parse(text)?;
    assert_eq!(
        field(&value, "format")?.text(),
        Some("fss.deployment_backup_report.v1")
    );
    Ok(value)
}

fn success(output: &Output, status: &str, profile: &str) -> TestResult<Value> {
    let value = report(output)?;
    assert!(output.status.success(), "backup refused: {value:?}");
    assert_eq!(field(&value, "status")?.text(), Some(status));
    assert_eq!(field(&value, "profile")?.text(), Some(profile));
    Ok(value)
}

fn refused(output: &Output, error: &str, exit: i32) -> TestResult {
    let value = report(output)?;
    assert_eq!(
        output.status.code(),
        Some(exit),
        "unexpected exit: {value:?}"
    );
    assert_eq!(field(&value, "status")?.text(), Some("refused"));
    assert_eq!(field(&value, "error_id")?.text(), Some(error), "{value:?}");
    Ok(())
}

fn pin(report: &Value) -> TestResult<String> {
    let text = field(report, "manifest_digest")?
        .text()
        .ok_or("manifest digest")?;
    Ok(ContentDigest::parse(text)?.to_text())
}

fn same_snapshot(left: &Value, right: &Value) -> TestResult {
    for name in [
        "manifest_digest",
        "site",
        "source_anchor",
        "source_ledger_root",
        "source_effects_root",
        "file_count",
        "total_bytes",
        "deployment_limits",
    ] {
        assert_eq!(
            field(left, name)?,
            field(right, name)?,
            "snapshot changed: {name}"
        );
    }
    Ok(())
}

fn limit_values(limits: DeploymentLimits) -> [(&'static str, u64); 9] {
    [
        ("spool_object_max_bytes", limits.spool_object_max_bytes),
        ("spool_total_max_bytes", limits.spool_total_max_bytes),
        ("manifest_children_max", limits.manifest_children_max as u64),
        ("batch_entries_max", limits.batch_entries_max as u64),
        (
            "journal_record_max_bytes",
            u64::from(limits.journal_record_max_bytes),
        ),
        ("max_roots", limits.max_roots as u64),
        ("max_tombstones", limits.max_tombstones as u64),
        ("spool_max_objects", limits.spool_max_objects as u64),
        ("scan_max_objects", limits.scan_max_objects as u64),
    ]
}

fn with_limits(mut args: Vec<OsString>, limits: DeploymentLimits) -> Vec<OsString> {
    for (name, value) in limit_values(limits) {
        args.extend([
            format!("--{}", name.replace('_', "-")).into(),
            value.to_string().into(),
        ]);
    }
    args
}

#[test]
fn populated_roundtrip_preserves_custom_limits_evidence_and_the_committed_prefix() -> TestResult {
    let fixture = Fixture::with_extra("backup-cli-roundtrip", 0)?;
    let source = fixture.directory.join("bounded-deployment");
    let bundle = fixture.directory.join("approved-bundle");
    let destination = fixture.directory.join("restored-deployment");
    let limits = DeploymentLimits {
        spool_object_max_bytes: 128 * 1024,
        spool_total_max_bytes: 4 * 1024 * 1024,
        manifest_children_max: 64,
        batch_entries_max: 64,
        journal_record_max_bytes: 128 * 1024,
        max_roots: 32,
        max_tombstones: 24,
        spool_max_objects: 256,
        scan_max_objects: 512,
    };
    let cx = fixture::context(&fixture.directory)?;
    let mut deployment =
        ReferenceDeployment::open_with_limits(&source, fixture::SITE, limits, &cx)?;
    let slot = SlotName::parse("custody-source")?;
    let staged = deployment.stage_and_publish(&slot, &[fixture::SOURCE, fixture::COUNTER], &cx)?;
    deployment.publish_and_commit(&slot, &staged.manifest, fixture.event.interval, &cx)?;
    let mut event = fixture.event.clone();
    event.model_receipts = vec![staged.root];
    let published = deployment.publish_event(
        &ReferencePolicyDecision {
            event: event.clone(),
            action: ReferencePolicyAction::Hold,
        },
        &cx,
    )?;
    let source_anchor = deployment.current_anchor().clone();
    drop(deployment);
    cx.drain_and_finalize();
    let source_before = inventory(&source)?;

    let planned = success(
        &run(
            &fixture.directory,
            &with_limits(arguments("plan", Some(&source), None, None), limits),
        )?,
        "planned",
        BACKUP_PROFILE,
    )?;
    assert_eq!(field(&planned, "site")?.text(), Some(fixture::SITE));
    assert!(
        field(&planned, "file_count")?
            .integer()
            .ok_or("file count")?
            > 3
    );
    for (name, number) in limit_values(limits) {
        assert_eq!(
            field(field(&planned, "deployment_limits")?, name)?.integer(),
            Some(i128::from(number))
        );
    }
    // This approval exists before, and separately from, the bundle being authenticated.
    let approval = fixture.directory.join("approved-manifest.txt");
    fs::write(&approval, pin(&planned)?)?;
    let expected = fs::read_to_string(&approval)?;
    let admitted_files = field(&planned, "file_count")?
        .integer()
        .ok_or("file count")?;
    let admitted_bytes = field(&planned, "total_bytes")?
        .integer()
        .ok_or("total bytes")?;
    let exact_bounds = |mut args: Vec<OsString>| {
        args.extend([
            "--max-files".into(),
            admitted_files.to_string().into(),
            "--max-total-bytes".into(),
            admitted_bytes.to_string().into(),
        ]);
        args
    };
    let created = success(
        &run(
            &fixture.directory,
            &exact_bounds(with_limits(
                arguments("create", Some(&source), Some(&bundle), Some(&expected)),
                limits,
            )),
        )?,
        "created",
        BACKUP_PROFILE,
    )?;
    same_snapshot(&planned, &created)?;
    let bundle_before = inventory(&bundle)?;
    let inspected = success(
        &run(
            &fixture.directory,
            &exact_bounds(arguments("inspect", None, Some(&bundle), Some(&expected))),
        )?,
        "verified",
        BACKUP_PROFILE,
    )?;
    same_snapshot(&planned, &inspected)?;

    let manifest = BackupManifest::from_bytes(
        &fs::read(bundle.join(BACKUP_MANIFEST_FILENAME))?,
        ContentDigest::parse(&expected)?,
        BackupLimits::default(),
    )?;
    assert_eq!(manifest.deployment_limits(), &limits);
    assert_eq!(manifest.source_anchor(), &source_anchor);
    let restored = success(
        &run(
            &fixture.directory,
            &exact_bounds(arguments(
                "restore",
                Some(&destination),
                Some(&bundle),
                Some(&expected),
            )),
        )?,
        "restored",
        BACKUP_PROFILE,
    )?;
    same_snapshot(&planned, &restored)?;
    for report in [&created, &inspected, &restored] {
        let limits = field(report, "backup_limits")?;
        assert_eq!(field(limits, "max_files")?.integer(), Some(admitted_files));
        assert_eq!(
            field(limits, "max_total_bytes")?.integer(),
            Some(admitted_bytes)
        );
    }
    let restoration = field(&restored, "restoration")?;
    assert_eq!(
        field(restoration, "alert_effects_disabled")?.boolean(),
        Some(true)
    );
    assert_eq!(
        field(restoration, "effect_reconciliation_performed")?.boolean(),
        Some(false)
    );
    assert_ne!(
        field(restoration, "destination_anchor")?,
        field(&planned, "source_anchor")?
    );
    assert!(!destination.join(RESTORE_INCOMPLETE_FILENAME).exists());
    for file in manifest.files() {
        let original = fs::read(source.join(file.relative_path()))?;
        let retained = fs::read(
            bundle
                .join(BACKUP_PAYLOAD_DIRECTORY)
                .join(file.relative_path()),
        )?;
        assert!(
            original == retained,
            "bundle changed a retained file: {}",
            file.relative_path()
        );
        let recovered = fs::read(destination.join(file.relative_path()))?;
        if file.relative_path() == "ledger/journal.fssj" {
            assert!(
                recovered.starts_with(&original) && recovered.len() > original.len(),
                "restoration must retain the exact authority prefix and append its fence"
            );
        } else {
            assert!(
                original == recovered,
                "restore changed a retained file: {}",
                file.relative_path()
            );
        }
    }
    assert!(
        inventory(&source)? == source_before,
        "source changed during recovery"
    );
    assert!(
        inventory(&bundle)? == bundle_before,
        "inspection/restoration changed the bundle"
    );

    let cx = fixture::context(&fixture.directory)?;
    let recovered =
        ReferenceDeployment::open_with_limits(&destination, fixture::SITE, limits, &cx)?;
    assert_eq!(recovered.limits(), &limits);
    let (current_event, receipt) = recovered.current_event_authority(&event.event_id)?;
    assert_eq!(current_event, event);
    assert_eq!(receipt.event_root, published.event_root);
    assert!(recovered.publisher().spool().read(fixture.source)? == fixture::SOURCE);
    assert!(recovered.publisher().spool().read(fixture.counter)? == fixture::COUNTER);
    let fence = recovered
        .ledger()
        .current()
        .objects
        .get(&ObjectId::parse(RESTORE_FENCE_OBJECT_ID)?)
        .ok_or("missing retained restore fence")?;
    assert_eq!(fence.family, FAMILY_RESTORE_FENCE);
    assert_eq!(
        fence.payload_digest.to_text(),
        field(restoration, "fence_digest")?
            .text()
            .ok_or("fence digest")?
    );
    drop(recovered);
    cx.drain_and_finalize();
    Ok(())
}

#[test]
fn malformed_authority_pins_and_restore_overrides_refuse_before_io() -> TestResult {
    let fixture = Fixture::with_extra("backup-cli-preflight", 0)?;
    let source = fixture.directory.join("must-not-open-source");
    let bundle = fixture.directory.join("must-not-open-bundle");
    let destination = fixture.directory.join("must-not-create-destination");
    let expected = ContentDigest::sha256(b"independently approved test snapshot").to_text();
    let plan = arguments("plan", Some(&source), None, None);
    let mut no_authority = plan.clone();
    no_authority.retain(|arg| arg != "--allow-originals");
    let mut cases = vec![
        Vec::new(),
        no_authority,
        arguments("create", Some(&source), Some(&bundle), None),
        arguments(
            "inspect",
            None,
            Some(&bundle),
            Some("not-a-manifest-digest"),
        ),
        arguments(
            "restore",
            Some(&destination),
            Some(&bundle),
            Some(&format!("sha256:{}", "0".repeat(64))),
        ),
        arguments("plan", Some(&source), None, Some(&expected)),
        arguments("inspect", Some(&source), Some(&bundle), Some(&expected)),
        vec!["plan".into(), "--root".into(), "--allow-originals".into()],
    ];
    for extra in [
        vec!["--allow-originals"],
        vec!["--unknown", "value"],
        vec!["--max-files", "0"],
        vec!["--max-files", "262145"],
        vec!["--max-files", "-1"],
        vec!["--max-files", "many"],
        vec!["--scan-max-objects", "1"],
        vec!["--max-files", "2", "--max-files", "3"],
    ] {
        let mut args = plan.clone();
        args.extend(extra.into_iter().map(OsString::from));
        cases.push(args);
    }
    for (action, root, extra) in [
        ("inspect", None, ["--max-roots", "32"]),
        (
            "restore",
            Some(destination.as_path()),
            ["--spool-max-objects", "256"],
        ),
    ] {
        let mut args = arguments(action, root, Some(&bundle), Some(&expected));
        args.extend(extra.into_iter().map(OsString::from));
        cases.push(args);
    }
    let before = inventory(&fixture.directory)?;
    for args in cases {
        refused(
            &run(&fixture.directory, &args)?,
            fss_cli::ERR_CLI_MALFORMED_VALUE,
            2,
        )?;
    }
    assert!(
        inventory(&fixture.directory)? == before,
        "invalid requests performed writes"
    );
    assert!(!source.exists() && !bundle.exists() && !destination.exists());
    Ok(())
}

#[test]
fn independent_pins_bounds_and_existing_destinations_never_merge_or_overwrite() -> TestResult {
    let fixture = Fixture::with_extra("backup-cli-pins", 0)?;
    let bundle = fixture.directory.join("bundle");
    let destination = fixture.directory.join("uncreated-restore");
    let source_before = inventory(&fixture.root)?;
    let planned = success(
        &run(
            &fixture.directory,
            &arguments("plan", Some(&fixture.root), None, None),
        )?,
        "planned",
        BACKUP_PROFILE,
    )?;
    let expected = pin(&planned)?;
    let wrong = ContentDigest::sha256(b"a different snapshot was approved").to_text();
    refused(
        &run(
            &fixture.directory,
            &arguments("create", Some(&fixture.root), Some(&bundle), Some(&wrong)),
        )?,
        "ERR-BACKUP-PIN-001",
        1,
    )?;
    assert!(!bundle.exists());
    let mut bounded = arguments(
        "create",
        Some(&fixture.root),
        Some(&bundle),
        Some(&expected),
    );
    bounded.extend(["--max-total-bytes".into(), "1".into()]);
    refused(
        &run(&fixture.directory, &bounded)?,
        "ERR-BACKUP-LIMIT-001",
        1,
    )?;
    assert!(!bundle.exists());
    success(
        &run(
            &fixture.directory,
            &arguments(
                "create",
                Some(&fixture.root),
                Some(&bundle),
                Some(&expected),
            ),
        )?,
        "created",
        BACKUP_PROFILE,
    )?;
    let bundle_before = inventory(&bundle)?;
    for (action, root) in [("inspect", None), ("restore", Some(destination.as_path()))] {
        refused(
            &run(
                &fixture.directory,
                &arguments(action, root, Some(&bundle), Some(&wrong)),
            )?,
            "ERR-BACKUP-PIN-001",
            1,
        )?;
    }
    assert!(!destination.exists());
    let occupied = fixture.directory.join("occupied-destination");
    fs::create_dir(&occupied)?;
    fs::write(
        occupied.join("operator-data"),
        b"existing destination must survive",
    )?;
    let occupied_before = inventory(&occupied)?;
    refused(
        &run(
            &fixture.directory,
            &arguments(
                "create",
                Some(&fixture.root),
                Some(&occupied),
                Some(&expected),
            ),
        )?,
        "ERR-BACKUP-DESTINATION-001",
        1,
    )?;
    refused(
        &run(
            &fixture.directory,
            &arguments("restore", Some(&occupied), Some(&bundle), Some(&expected)),
        )?,
        "ERR-BACKUP-DESTINATION-001",
        1,
    )?;
    assert!(
        inventory(&occupied)? == occupied_before,
        "existing destination was modified"
    );
    assert!(
        inventory(&fixture.root)? == source_before,
        "source was modified"
    );
    assert!(inventory(&bundle)? == bundle_before, "bundle was modified");
    Ok(())
}

#[test]
fn tampered_originals_refuse_inspection_and_restore_before_destination_reservation() -> TestResult {
    let fixture = Fixture::with_extra("backup-cli-corruption", 0)?;
    let bundle = fixture.directory.join("bundle");
    let destination = fixture.directory.join("must-not-activate");
    let source_before = inventory(&fixture.root)?;
    let planned = success(
        &run(
            &fixture.directory,
            &arguments("plan", Some(&fixture.root), None, None),
        )?,
        "planned",
        BACKUP_PROFILE,
    )?;
    let expected = pin(&planned)?;
    success(
        &run(
            &fixture.directory,
            &arguments(
                "create",
                Some(&fixture.root),
                Some(&bundle),
                Some(&expected),
            ),
        )?,
        "created",
        BACKUP_PROFILE,
    )?;
    let source_object = fixture.object_path(fixture.source);
    let copied_object = bundle
        .join(BACKUP_PAYLOAD_DIRECTORY)
        .join(source_object.strip_prefix(&fixture.root)?);
    let mut bytes = fs::read(&copied_object)?;
    *bytes.last_mut().ok_or("empty source envelope")? ^= 1;
    fs::write(&copied_object, bytes)?;
    let corrupt_before = inventory(&bundle)?;
    refused(
        &run(
            &fixture.directory,
            &arguments("inspect", None, Some(&bundle), Some(&expected)),
        )?,
        "ERR-BACKUP-VERIFY-001",
        1,
    )?;
    refused(
        &run(
            &fixture.directory,
            &arguments(
                "restore",
                Some(&destination),
                Some(&bundle),
                Some(&expected),
            ),
        )?,
        "ERR-BACKUP-VERIFY-001",
        1,
    )?;
    assert!(
        !destination.exists(),
        "unverified bundle reserved a destination"
    );
    assert!(
        inventory(&bundle)? == corrupt_before,
        "verification rewrote the corrupt bundle"
    );
    assert!(
        inventory(&fixture.root)? == source_before,
        "verification changed the source"
    );
    Ok(())
}

#[test]
fn populated_agent_process_roundtrip_inspects_history_without_restoring_authority() -> TestResult {
    let fixture = Fixture::with_extra("backup-cli-agent", 0)?;
    agent_roundtrip(
        &fixture.directory,
        &fixture.root,
        BACKUP_PROFILE,
        fss_reference::deployment_backup::AGENT_BACKUP_PROFILE,
    )
}

#[test]
fn native_agent_inspection_uses_the_planned_profile_before_and_after_restore() -> TestResult {
    let fixture = Fixture::new("backup-cli-native")?;
    let source = fixture.directory.join("native");
    let manifest = fss_daemon::SiteManifest::parse_json(
        r#"{
            "schema":"fss.site_manifest.v1", "site_id":"site:backup-native",
            "ring_cap_bytes":1048576, "retain_hot_ns":1000000000,
            "soft_watermark_pct":75, "hard_watermark_pct":95,
            "pack_target_bytes":65536, "scrub_budget_bytes_per_tick":1048576,
            "cameras":[{
                "sensor_id":"sensor:backup", "adapter":"synthetic",
                "endpoint":"synthetic://backup", "secret_id":"secret:test:backup",
                "priority_tier":"standard", "zone_id":"test", "dimensions":[32,32],
                "failure_domains":["power:test"], "gop_frames":1
            }]
        }"#,
    )?;
    drop(fss_daemon::StorageEngine::open(&manifest, Some(&source))?);
    agent_roundtrip(
        &fixture.directory,
        &source,
        fss_reference::deployment_backup::NATIVE_V2_BACKUP_PROFILE,
        fss_reference::deployment_backup::NATIVE_V2_AGENT_BACKUP_PROFILE,
    )
}

fn agent_roundtrip(
    directory: &Path,
    source: &Path,
    initial_profile: &str,
    profile: &str,
) -> TestResult {
    use fss_core::{AgentView, PrincipalId};
    use fss_reference::deployment_session::{OpenSessionRequest, open_session};

    // A refused lookup used to bootstrap a sessions-only journal. The next
    // plan then failed recovery because no publications existed alongside it.
    let plan = arguments("plan", Some(source), None, None);
    let before = inventory(source)?;
    let initial = success(&run(directory, &plan)?, "planned", initial_profile)?;
    for transition in ["list", "claim-list", "finding-list"] {
        let result = Command::new(env!("CARGO_BIN_EXE_fss"))
            .current_dir(directory)
            .args(["investigate", "--json", "--root"])
            .arg(source)
            .args([
                "--principal",
                "principal:agent-recovery-cli",
                "--session",
                "session:unused",
                "--transition",
                transition,
            ])
            .output()?;
        assert_eq!(result.status.code(), Some(5));
        assert!(result.stderr.is_empty());
        let reply = json_input::parse(std::str::from_utf8(&result.stdout)?)?;
        assert_eq!(field(&reply, "outcome")?.text(), Some("refused"));
        assert_eq!(
            field(&reply, "errorId")?.text(),
            Some("ERR-AGENT-SESSION-NOT-FOUND-001")
        );
        assert_eq!(inventory(source)?, before, "{transition}");
        let repeated = success(&run(directory, &plan)?, "planned", initial_profile)?;
        assert_eq!(repeated, initial);
    }

    let mission = "Keep the unresolved case available after disk replacement";
    let opened = open_session(
        source,
        &OpenSessionRequest {
            mission: mission.into(),
            objective: "Preserve exact uncertainty and custody".into(),
            principal: PrincipalId::parse("principal:agent-recovery-cli")?,
            view: AgentView::Brief,
            token_budget: 100_000,
        },
    )?;
    let mut retained_sessions = vec![opened.session.session_id.clone()];
    for number in 1..5 {
        let additional = open_session(
            source,
            &OpenSessionRequest {
                mission: format!("{mission}; investigation {number}"),
                objective: "Keep independently retained investigation context".into(),
                principal: opened.session.principal_id.clone(),
                view: AgentView::Brief,
                token_budget: 100_000,
            },
        )?;
        retained_sessions.push(additional.session.session_id);
    }
    let source_before = inventory(source)?;
    let planned_output = run(directory, &plan)?;
    let planned = success(&planned_output, "planned", profile)?;
    assert_eq!(
        field(field(&planned, "agent_state")?, "session_count")?.integer(),
        Some(5)
    );
    assert!(!std::str::from_utf8(&planned_output.stdout)?.contains(mission));
    let source_output = run(
        directory,
        &arguments("agent-inspect", Some(source), None, None),
    )?;
    let source_state = agent_report(&source_output)?;
    assert!(
        source_output.stdout.len() > 16 * 1024,
        "fixture must exceed the metadata report ceiling"
    );
    assert!(source_output.status.success(), "{source_state:?}");
    assert_eq!(field(&source_state, "profile")?.text(), Some(profile));
    for key in ["source_anchor", "agent_state"] {
        assert_eq!(field(&source_state, key)?, field(&planned, key)?);
    }
    assert_eq!(
        field(&source_state, "status")?.text(),
        Some("agent-inspected")
    );
    assert_eq!(
        field(&source_state, "historical_only")?.boolean(),
        Some(true)
    );
    assert_eq!(
        field(&source_state, "restore_fence_present")?.boolean(),
        Some(false)
    );
    assert_eq!(
        field(&source_state, "authority_granted")?.boolean(),
        Some(false)
    );
    let sessions = field(&source_state, "sessions")?
        .array()
        .ok_or("sessions array")?;
    assert_eq!(sessions.len(), retained_sessions.len());
    let actual_sessions: std::collections::BTreeSet<_> = sessions
        .iter()
        .map(|value| {
            field(field(value, "session")?, "sessionId")?
                .text()
                .map(str::to_owned)
                .ok_or_else(|| "missing retained session identity".into())
        })
        .collect::<TestResult<_>>()?;
    assert_eq!(
        actual_sessions,
        retained_sessions
            .iter()
            .map(ToString::to_string)
            .collect::<std::collections::BTreeSet<_>>(),
    );
    assert!(std::str::from_utf8(&source_output.stdout)?.contains(mission));
    let expected = pin(&planned)?;
    let bundle = directory.join("agent-bundle");
    let destination = directory.join("agent-restored");
    for (action, root, expected_status) in [
        ("create", Some(source), "created"),
        ("inspect", None, "verified"),
        ("restore", Some(destination.as_path()), "restored"),
    ] {
        let output = run(
            directory,
            &arguments(action, root, Some(&bundle), Some(&expected)),
        )?;
        let value = report(&output)?;
        assert!(output.status.success(), "{value:?}");
        assert_eq!(field(&value, "status")?.text(), Some(expected_status));
        assert_eq!(field(&value, "profile")?.text(), Some(profile));
        same_snapshot(&planned, &value)?;
        if action == "restore" {
            assert_eq!(
                field(field(&value, "restoration")?, "agent_mutations_disabled")?.boolean(),
                Some(true),
            );
        }
    }
    assert!(inventory(source)? == source_before);
    let before = inventory(&destination)?;
    let output = run(
        directory,
        &arguments("agent-inspect", Some(&destination), None, None),
    )?;
    let restored = agent_report(&output)?;
    assert!(output.stdout.len() > 16 * 1024);
    assert!(output.status.success(), "{restored:?}");
    assert_eq!(field(&restored, "profile")?.text(), Some(profile));
    assert_eq!(
        field(&restored, "restore_fence_present")?.boolean(),
        Some(true)
    );
    assert_eq!(
        field(&restored, "authority_granted")?.boolean(),
        Some(false)
    );
    for name in [
        "agent_state",
        "sessions",
        "workspace_revisions",
        "claims",
        "cases",
        "publications",
    ] {
        assert_eq!(
            field(&restored, name)?,
            field(&source_state, name)?,
            "historical state changed: {name}"
        );
    }
    assert!(inventory(&destination)? == before);
    let mut denied = arguments("agent-inspect", Some(&destination), None, None);
    denied.retain(|value| value != "--allow-originals");
    refused(
        &run(directory, &denied)?,
        fss_cli::ERR_CLI_MALFORMED_VALUE,
        2,
    )?;
    assert!(inventory(&destination)? == before);

    let orient = |root: &Path, error: &str, reason: &str| -> TestResult {
        let saved = inventory(root)?;
        let first = Command::new(env!("CARGO_BIN_EXE_fss"))
            .current_dir(directory)
            .args(["session", "orient", "--json", "--root"])
            .arg(root)
            .arg("--session")
            .arg(opened.session.session_id.as_str())
            .arg("--principal")
            .arg(opened.session.principal_id.as_str())
            .output()?;
        assert!(inventory(root)? == saved, "refusal wrote to {root:?}");
        assert!(first.stderr.is_empty());
        let refusal = json_input::parse(std::str::from_utf8(&first.stdout)?)?;
        if error == fss_cli::ERR_CLI_RUNTIME_FAILURE {
            // A malformed receipt prevents an independent anchor read. Do
            // not invent a session envelope to explain that second failure.
            assert_eq!(first.status.code(), Some(1), "{root:?}");
            assert_eq!(
                field(&refusal, "schema")?.text(),
                Some("fss.cli_diagnostic.v1")
            );
            assert_eq!(field(&refusal, "error_id")?.text(), Some(error));
            assert_eq!(field(&refusal, "effect_started")?.boolean(), Some(false));
            assert_eq!(field(&refusal, "retryable")?.boolean(), Some(false));
            assert!(
                field(&refusal, "detail")?
                    .text()
                    .is_some_and(|message| message.contains(reason))
            );
            assert!(
                field(&refusal, "recovery_hint")?
                    .text()
                    .is_some_and(|hint| hint.contains("fss doctor --json --root <DIR>"))
            );
            return Ok(());
        }
        assert_eq!(first.status.code(), Some(5), "{root:?}");
        assert_eq!(field(&refusal, "outcome")?.text(), Some("refused"));
        assert_eq!(field(&refusal, "errorId")?.text(), Some(error));
        assert!(
            field(&refusal, "degradation")?
                .array()
                .ok_or("degradation array")?
                .iter()
                .filter_map(Value::text)
                .any(|message| message.contains(reason)),
            "{root:?}: {refusal:?}"
        );
        Ok(())
    };
    // A historical session must stay fenced on the very first ordinary read.
    let invalid = fss_cli::ERR_AGENT_SESSION_STORE_INVALID;
    let historical = "historical read-only";
    orient(&destination, invalid, historical)?;
    let masks = |root: &Path, expected: &str| -> TestResult {
        let saved = inventory(root)?;
        let output = Command::new(env!("CARGO_BIN_EXE_fss"))
            .current_dir(directory)
            .args(["privacy", "list", "--json", "--root"])
            .arg(root)
            .arg("--session")
            .arg(opened.session.session_id.as_str())
            .arg("--principal")
            .arg(opened.session.principal_id.as_str())
            .output()?;
        assert!(inventory(root)? == saved, "mask refusal wrote to {root:?}");
        assert_eq!(output.status.code(), Some(5), "{root:?}");
        let refusal = json_input::parse(std::str::from_utf8(&output.stdout)?)?;
        assert_eq!(field(&refusal, "errorId")?.text(), Some(invalid));
        assert_eq!(field(&refusal, "outcome")?.text(), Some("refused"));
        assert_eq!(field(&refusal, "safeRetry")?.text(), Some("no"));
        assert_eq!(field(&refusal, "payload")?, &Value::Null);
        let warnings = field(&refusal, "warnings")?
            .array()
            .ok_or("warnings array")?
            .iter()
            .filter_map(Value::text)
            .collect::<Vec<_>>()
            .join(" ");
        assert!(warnings.contains(expected), "{root:?}: {warnings}");
        assert_eq!(warnings.contains(historical), expected == historical);
        assert_eq!(
            warnings.contains("--allow-originals"),
            expected == historical
        );
        assert!(!warnings.contains(root.to_string_lossy().as_ref()));
        Ok(())
    };
    masks(&destination, historical)?;
    if profile == fss_reference::deployment_backup::NATIVE_V2_AGENT_BACKUP_PROFILE {
        let doctor = |root: &Path, verified: bool| -> TestResult {
            let saved = inventory(root)?;
            let output = Command::new(env!("CARGO_BIN_EXE_fss"))
                .current_dir(directory)
                .args(["doctor", "--json", "--root"])
                .arg(root)
                .output()?;
            assert!(inventory(root)? == saved, "doctor wrote to {root:?}");
            assert!(output.stderr.is_empty());
            let report = json_input::parse(std::str::from_utf8(&output.stdout)?)?;
            assert_eq!(
                output.status.code(),
                Some(if verified { 0 } else { 3 }),
                "{root:?}: {report:?}"
            );
            let checks = field(&report, "checks")?.array().ok_or("checks")?;
            assert_eq!(checks.len(), 7);
            let packs = checks
                .iter()
                .find(|check| {
                    field(check, "id").ok().and_then(Value::text) == Some("objects.packs")
                })
                .ok_or("objects.packs")?;
            assert_eq!(
                field(packs, "restore_fence_verified")?.boolean(),
                Some(verified),
                "{root:?}"
            );
            if verified {
                assert_eq!(field(&report, "verdict")?.text(), Some("healthy"));
                assert_eq!(field(packs, "status")?.text(), Some("clean"));
            } else {
                assert_eq!(
                    field(&report, "verdict")?.text(),
                    Some("attention_required")
                );
                assert_eq!(
                    field(packs, "status")?.text(),
                    Some("restore_fence_unverified")
                );
            }
            Ok(())
        };
        doctor(&destination, true)?;
        // The source admission shared by plan, create and historical inspection
        // must check the restore evidence without opening or repairing a writer.
        let check_source = |root: &Path, error: Option<&str>| -> TestResult {
            let saved = inventory(root)?;
            for command in ["agent-inspect", "plan"] {
                let output = run(directory, &arguments(command, Some(root), None, None))?;
                assert!(inventory(root)? == saved, "{command} wrote to {root:?}");
                if let Some(error) = error {
                    assert!(!output.status.success(), "{command} admitted {root:?}");
                    refused(&output, error, 1)?;
                } else if command == "plan" {
                    success(&output, "planned", profile)?;
                } else {
                    assert!(output.status.success(), "{command} refused {root:?}");
                    assert_eq!(agent_report(&output)?, restored);
                }
            }
            Ok(())
        };
        check_source(&destination, None)?;
        // Neither a byte limit nor an observation limit is evidence of damage.
        for limits in [
            fss_reference::DoctorLimits {
                max_journal_bytes: 1,
                ..fss_reference::DoctorLimits::default()
            },
            fss_reference::DoctorLimits {
                max_sidecar_entries: 1,
                ..fss_reference::DoctorLimits::default()
            },
        ] {
            let report = fss_reference::inspect_deployment_with(
                &destination,
                fss_reference::DoctorIo::host(),
                limits,
            );
            assert_eq!(
                report.verdict,
                fss_reference::DoctorVerdict::AttentionRequired
            );
            let packs = report.check("objects.packs").ok_or("pack check")?;
            assert_eq!(packs.status, "over_budget");
            assert_eq!(
                packs.fields.get("restore_fence_verified"),
                Some(&fss_reference::DoctorValue::Bool(false))
            );
            assert!(packs.fields.contains_key("limit_name"));
        }
        // A refusal must not exercise recovery, even on a writable site. Start each
        // observation from an independent copy, including the original empty files.
        for case in [
            "stale",
            "missing",
            "uncommitted",
            "short",
            "payload",
            "interrupted",
            "boundary",
            "corrupt_boundary",
            "wrong_prefix",
            "pending_append",
            "manifest_deleted",
            "torn_deletion",
            "busy",
            "limits",
            "malformed_migration",
            "unlisted_migration",
        ] {
            let copy = directory.join(format!("observe-{case}"));
            fs::create_dir(&copy)?;
            // The backup reader requires the entire layout, including empty
            // directories. A missing directory would mask the fault under test.
            let mut pending = vec![destination.clone()];
            while let Some(parent) = pending.pop() {
                for entry in fs::read_dir(parent)? {
                    let entry = entry?;
                    if entry.file_type()?.is_dir() {
                        fs::create_dir(copy.join(entry.path().strip_prefix(&destination)?))?;
                        pending.push(entry.path());
                    }
                }
            }
            let mut exercised = false;
            for (path, original) in &before {
                let relative = path.strip_prefix(&destination)?;
                let target = copy.join(relative);
                fs::create_dir_all(target.parent().ok_or("missing parent")?)?;
                let mut bytes = original.clone();
                match (case, relative.to_str().ok_or("fixture name")?) {
                    ("limits", "LAYOUT") => {
                        let mut layout =
                            fss_reference::migration::DeploymentLayoutV2::parse_canonical_text(
                                std::str::from_utf8(original)?,
                            )?;
                        layout.limits_digest = ContentDigest::sha256(b"changed limits");
                        bytes = layout.to_canonical_text().into_bytes();
                    }
                    ("stale", "objects/index/pack-index.fssi") => {
                        bytes = fss_pack::PackIndex::new().encode_snapshot()?;
                    }
                    ("missing", "objects/index/pack-index.fssi")
                    | ("boundary", "objects/index/pack-boundary.fssb") => {
                        exercised = true;
                        continue;
                    }
                    ("corrupt_boundary", "objects/index/pack-boundary.fssb") => {
                        *bytes.last_mut().ok_or("missing boundary")? ^= 1;
                    }
                    ("wrong_prefix" | "pending_append", "objects/index/pack-boundary.fssb") => {
                        let mut record = fss_pack::PackBoundaryRecord::decode(&bytes)?;
                        if case == "wrong_prefix" {
                            record.committed_prefix_sha256[0] ^= 1;
                        } else {
                            record.state = fss_pack::PackBoundaryState::IntentInFlight;
                            record.intended_end_offset += 1;
                            record.intended_batch_sha256 = ContentDigest::sha256(b"x").bytes();
                        }
                        bytes = record.encode()?.to_vec();
                    }
                    ("short", name) if name.ends_with(".fssp") => {
                        bytes.pop().ok_or("missing pack record")?;
                    }
                    ("payload", name) if name.ends_with(".fssp") => {
                        // Change one payload byte without moving the record boundary.
                        let index = bytes.len().checked_sub(5).ok_or("missing payload")?;
                        bytes[index] ^= 1;
                    }
                    ("uncommitted", name) if name.ends_with(".fssp") => {
                        bytes.extend_from_slice(b"FSSP");
                    }
                    ("manifest_deleted", "objects/roots/object-tombstones.fssr") => {
                        let mut record = b"FSTD\0\x01\0\0".to_vec();
                        record.extend(ContentDigest::parse(&expected)?.bytes());
                        record.extend(ContentDigest::sha256(b"historical only").bytes());
                        record.extend(fss_pack::crc32c(&record).to_be_bytes());
                        bytes.extend(record);
                    }
                    ("torn_deletion", "objects/roots/object-tombstones.fssr") => {
                        bytes.extend_from_slice(b"FST");
                    }
                    _ => {}
                }
                exercised |= bytes != *original;
                fs::write(target, bytes)?;
            }
            if case == "interrupted" {
                let path = copy.join(RESTORE_INCOMPLETE_FILENAME);
                assert!(!path.exists());
                fs::write(path, b"incomplete")?;
                let saved = inventory(&copy)?;
                let report = fss_reference::inspect_deployment(&copy);
                assert_eq!(
                    report.verdict,
                    fss_reference::DoctorVerdict::AttentionRequired
                );
                let layout = report.check("deployment.layout").ok_or("layout check")?;
                assert_eq!(layout.status, "restore_incomplete");
                assert!(inventory(&copy)? == saved);
                check_source(&copy, Some("ERR-BACKUP-RECOVERY-001"))?;
                continue;
            }
            if case == "malformed_migration" {
                let path = copy.join(fss_reference::migration::MIGRATION_RECEIPT_FILENAME);
                assert!(!path.exists());
                fs::write(path, b"{}")?;
                doctor(&copy, false)?;
                check_source(&copy, Some("ERR-BACKUP-VERIFY-001"))?;
                orient(
                    &copy,
                    fss_cli::ERR_CLI_RUNTIME_FAILURE,
                    "migration receipt failed verification",
                )?;
                continue;
            }
            if case == "unlisted_migration" {
                use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
                use fss_reference::migration::{
                    MIGRATION_RECEIPT_FILENAME, MigrationRequest, migrate_v1_to_v2,
                };
                // Even a genuine receipt for the same genesis cannot change
                // the origin after a native restore. Prove that the ordinary
                // snapshot reader can use it before testing the extra check.
                let legacy = directory.join("empty-legacy");
                let migrated = directory.join("empty-migrated");
                let cx = fixture::context(directory)?;
                drop(ReferenceDeployment::open(
                    &legacy,
                    "site:backup-native",
                    &cx,
                )?);
                let req = MigrationRequest::new(&legacy, &migrated);
                let receipt = migrate_v1_to_v2(&req, &|| false)?;
                assert_eq!(receipt.batches_migrated, 0);
                let target = copy.join(MIGRATION_RECEIPT_FILENAME);
                assert!(!target.exists());
                fs::copy(migrated.join(MIGRATION_RECEIPT_FILENAME), target)?;
                let history =
                    DeploymentHistory::read_metadata_bounded(&copy, &OrientLimits::default())?;
                history.snapshot_at(history.head())?;
                exercised = true;
            }
            if case == "busy" {
                let lock = fs::File::open(copy.join("LOCK"))?;
                lock.try_lock()?;
                // The observer must still run with a live writer lock.
                let report = fss_reference::inspect_deployment(&copy);
                let packs = report.check("objects.packs").ok_or("pack check")?;
                assert_eq!(
                    packs.fields.get("restore_fence_verified"),
                    Some(&fss_reference::DoctorValue::Bool(true))
                );
                orient(&copy, fss_cli::ERR_AGENT_SESSION_STORE_LOCKED, "held")?;
                check_source(&copy, Some("ERR-BACKUP-LOCKED-001"))?;
            } else {
                assert!(exercised, "unchanged fixture for {case}");
                doctor(&copy, matches!(case, "stale" | "missing"))?;
                let error = match case {
                    "stale" | "missing" => None,
                    "limits" => Some("ERR-BACKUP-PROFILE-001"),
                    "boundary" | "pending_append" => Some("ERR-BACKUP-RECOVERY-001"),
                    _ => Some("ERR-BACKUP-VERIFY-001"),
                };
                check_source(&copy, error)?;
                let reason = match case {
                    "stale" | "missing" => historical,
                    _ => "deployment recovery fence custody is invalid",
                };
                orient(&copy, invalid, reason)?;
                match case {
                    "stale" | "missing" => masks(&copy, historical)?,
                    "manifest_deleted" | "corrupt_boundary" => masks(&copy, "unverified")?,
                    _ => {}
                }
            }
        }
    }
    assert!(inventory(&destination)? == before);
    Ok(())
}
