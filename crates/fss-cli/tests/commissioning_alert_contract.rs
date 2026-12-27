#![forbid(unsafe_code)]
//! RC-T22 lab. The receiver process has no journal access for reconciliation.
//! It attests one signed loopback delivery, then exits before the Rust recheck.

#[path = "../../fss-reference/tests/yolox_support/person.rs"]
mod person;
#[path = "commissioning_alert_contract/widths.rs"]
mod widths;

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_core::{
    AgentView, CanonicalEncoder, ContentDigest, EffectState, ObligationId, ObligationState,
    PrincipalId, TimestampNs, json_input,
};
use fss_daemon::SiteManifest;
use fss_reference::DurableEffectJournal;
use fss_reference::agent_follow::{AnchorToken, resolve_anchor, snapshot_anchor_token};
use fss_reference::agent_orient::{
    DeploymentHistory, DeploymentSnapshot, OrientError, OrientLimits, OrientRequest,
    orient_deployment_with_advisories,
};
use fss_reference::deployment_status::{
    HostStatusReadIo, StatusError, StatusLimits, inspect_deployment_status,
    inspect_deployment_status_with,
};
use fss_reference::notify::escalation::reconcile_notification_verified;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct PrivateSite(PathBuf);

impl Drop for PrivateSite {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> TestResult<PrivateSite> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path = std::env::temp_dir().join(format!("fss-t22-{}-{stamp}", std::process::id()));
    let mut dir = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(&path)?;
    Ok(PrivateSite(path))
}

fn run_dashboard(root: &Path, site: &str, view: &str) -> TestResult<std::process::Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-dashboard",
    ))
    .args(["--live", "--root"])
    .arg(root)
    .args(["--site", site, "--allow-local-metadata", "yes", view])
    .output()?)
}

fn verify_dashboard(root: &Path, snapshot: &DeploymentSnapshot) -> TestResult {
    use fss_reference::agent_orient::StandingCoverage;

    let out = run_dashboard(root, &snapshot.site_lineage, "--snapshot")?;
    assert!(out.status.success(), "dashboard refused the verified site");
    let frame = json_input::parse(std::str::from_utf8(&out.stdout)?)?;
    let values = frame.object().ok_or("dashboard frame")?;
    let pane = values["obligations_and_holds"].object().ok_or("duties")?;
    let situation = values["situation"].object().ok_or("situation")?;
    assert_eq!(values["site"].text(), Some(snapshot.site_lineage.as_str()));
    assert_eq!(
        situation["authority_root"].text(),
        Some(snapshot.anchor.state_root.to_text().as_str())
    );
    assert_eq!(
        situation["anchor_commit_sequence"].integer(),
        Some(i128::from(snapshot.position.commit_sequence))
    );
    assert_eq!(
        pane["effect_journal_digest"].text(),
        Some(snapshot.effect_journal_digest.to_text().as_str())
    );
    let budget = fss_reference::agent_orient::MetadataReadBudget::default();
    let history = DeploymentHistory::read_metadata_cancellable(
        root,
        &OrientLimits::default(),
        &budget,
        &|| false,
    )?;
    let charged = history.snapshot_at(history.head())?;
    assert_eq!(charged.anchor, snapshot.anchor);
    assert_eq!(
        charged.effect_journal_digest,
        snapshot.effect_journal_digest
    );
    let (bytes, attempts) = budget.consumed();
    assert!(bytes > 0 && attempts > 0);
    assert_eq!(
        pane["metadata_read_attempts"].integer(),
        Some(i128::from(attempts))
    );
    assert_eq!(
        pane["metadata_bytes_debited"].integer(),
        Some(i128::from(bytes))
    );
    let tui = run_dashboard(root, &snapshot.site_lineage, "--tui")?;
    assert!(tui.status.success());
    let tui = String::from_utf8(tui.stdout)?;
    assert!(tui.contains(&format!("{bytes} bytes in {attempts} read attempts.")));
    let projected = pane["projection_bytes_debited"]
        .integer()
        .ok_or("projection bytes")?;
    let probes = pane["projection_read_attempts"]
        .integer()
        .ok_or("projection attempts")?;
    assert!(projected >= 0 && probes >= 0);
    assert!(projected + i128::from(bytes) <= 256 * 1024 * 1024);
    assert!(probes + i128::from(attempts) <= 65_536);
    assert!(tui.contains(&format!(
        "{projected} more bytes in {probes} read attempts."
    )));
    match snapshot.standing_coverage {
        StandingCoverage::Verified(digest) => {
            let n = snapshot.open_obligations().len();
            assert_eq!(pane["standing_coverage"].text(), Some("verified"));
            assert_eq!(
                pane["standing_digest"].text(),
                Some(digest.to_text().as_str())
            );
            assert_eq!(pane["open_obligations"].integer(), Some(i128::try_from(n)?));
            assert!(tui.contains(&format!("open_obligations={n} ")));
            assert!(tui.contains("standing_coverage=verified"));
            if n > 0 {
                assert!(tui.contains("do not resend"));
            }
        }
        StandingCoverage::Unavailable => {
            assert_eq!(pane["standing_coverage"].text(), Some("missing"));
            assert_eq!(pane["open_obligations"].text(), Some("unknown"));
            assert!(tui.contains("standing_coverage=missing"));
            assert!(!tui.contains("open_obligations=0"));
        }
        StandingCoverage::Separate => return Err("unexpected legacy fixture".into()),
    }
    Ok(())
}

#[test]
fn status_never_certifies_a_torn_or_replaced_standing_journal() -> TestResult {
    let temp = scratch()?;
    let root = temp.0.join("site");
    let output = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["quickstart", "rtsp://127.0.0.1:1/never", "--root"])
        .arg(&root)
        .args(["--no-model", "--json"])
        .output()?;
    assert!(output.status.success());
    let path = root.join("effects/standing_alerts.fssj");
    let limits = StatusLimits::default();
    let read = || inspect_deployment_status(&root, &limits);
    assert!(read()?.standing.is_none());
    assert!(!path.exists());
    let history = || DeploymentHistory::read(&root, &limits.snapshot);
    let missing = history()?;
    let missing_head = missing.snapshot_at(missing.head())?;
    verify_dashboard(&root, &missing_head)?;
    assert!(!path.exists());
    assert!(
        !run_dashboard(&root, "other-site", "--snapshot")?
            .status
            .success()
    );
    let absent_token = AnchorToken::parse(&snapshot_anchor_token(&missing_head))
        .ok_or("missing absent journal token")?;
    let pulse = || {
        Command::new(env!("CARGO_BIN_EXE_fss"))
            .args(["orient", "--view", "pulse", "--json", "--root"])
            .arg(&root)
            .output()
    };
    let absent = pulse()?;
    assert!(absent.status.success());
    assert!(String::from_utf8(absent.stdout)?.contains("standing alerts unknown"));

    fs::write(&path, b"truncated")?;
    assert!(matches!(read(), Err(StatusError::Corrupt)));
    assert!(history().is_err());
    assert!(missing.snapshot_at(missing.head()).is_err());
    let torn = run_dashboard(&root, &missing_head.site_lineage, "--snapshot")?;
    assert!(!torn.status.success());
    assert!(!String::from_utf8(torn.stdout)?.contains("\"open_obligations\":0"));
    for command in [
        &["orient", "--view", "pulse"][..],
        &["orient", "--view", "brief", "--compact"],
        &["doctor", "--agent"],
    ] {
        let response = Command::new(env!("CARGO_BIN_EXE_fss"))
            .args(command)
            .args(["--json", "--root"])
            .arg(&root)
            .output()?;
        assert!(
            !response.status.success(),
            "{command:?} accepted a torn journal"
        );
        assert!(!String::from_utf8(response.stdout)?.contains("0 obligations open"));
    }
    assert_eq!(fs::read(&path)?, b"truncated");
    fs::write(&path, [])?;
    let empty = history()?;
    assert_eq!(empty.head(), missing.head());
    assert!(resolve_anchor(&empty, &absent_token).is_err());
    let scoped = empty.snapshot_at(empty.head())?;
    verify_dashboard(&root, &scoped)?;
    assert_ne!(
        scoped.effect_journal_digest,
        missing_head.effect_journal_digest
    );
    assert!(scoped.open_obligations().is_empty());
    assert_eq!(scoped.files_read, missing_head.files_read + 2);
    let known = pulse()?;
    assert!(known.status.success());
    assert!(!String::from_utf8(known.stdout)?.contains("standing alerts unknown"));
    assert!(
        read()?
            .standing
            .ok_or("missing empty journal")?
            .operations
            .is_empty()
    );
    let mut calls = 0;
    let report = inspect_deployment_status_with(&HostStatusReadIo, &root, &limits, &mut || {
        calls += 1;
        if calls == 3 {
            fs::write(&path, b"concurrent append").map_err(|_| StatusError::Unreadable)?;
        }
        Ok(())
    });
    assert!(matches!(report, Err(StatusError::Changed)));
    #[cfg(unix)]
    {
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(root.join("effects/journal.fssj"), &path)?;
        assert!(matches!(read(), Err(StatusError::Corrupt)));
        assert!(history().is_err());
    }
    Ok(())
}

/// A cold reader must see the same duty before paying for the full reply.
fn verify_cold_pulse(
    root: &Path,
    snapshot: &DeploymentSnapshot,
    principal: &PrincipalId,
    pending: Option<&ObligationId>,
    expect_wire_refusal: bool,
) -> TestResult {
    use fss_cli::compact_wire_client::{
        CompactWireError, ParsedAgentWireReply, WireClientPolicy, classify_and_validate_agent_reply,
    };

    let read = |options: &[&str]| -> TestResult<String> {
        let response = Command::new(env!("CARGO_BIN_EXE_fss"))
            .args(["orient", "--json", "--root"])
            .arg(root)
            .args(["--principal", principal.as_str()])
            .args(options)
            .output()?;
        assert!(response.status.success(), "commissioned Pulse refused");
        let mut result = String::from_utf8(response.stdout)?;
        assert_eq!(result.pop(), Some('\n'));
        Ok(result)
    };
    let wire = read(&["--view", "pulse", "--compact", "--budget-tokens", "300"])?;
    let policy = WireClientPolicy {
        expected_principal: Some(principal.as_str().to_owned()),
        expected_basis_digest: None,
        allow_legacy_v1_compact_fallback: false,
    };
    let ParsedAgentWireReply::CompactPulse(reply) =
        classify_and_validate_agent_reply(&wire, &policy)?
    else {
        return Err("expected a compact Pulse".into());
    };
    if expect_wire_refusal {
        assert!(reply.is_wire_budget_refusal());
        assert!(wire.contains(fss_cli::compact_envelope::ERR_COMPACT_WIRE_OVER_BUDGET));
        assert!(reply.coverage_gaps.is_empty());
    } else {
        assert_eq!(reply.outcome, "ok");
        assert_eq!(reply.coverage_gaps.len(), 1);
    }
    assert_eq!(reply.cost.wire_bytes, wire.len());
    assert!(wire.len() <= 1_536);
    assert_eq!(reply.anchor_site, snapshot.site_lineage);
    assert_eq!(reply.anchor_seq, snapshot.position.commit_sequence);
    assert_eq!(reply.anchor_root, snapshot.anchor.state_root);
    assert_eq!(
        reply.protected_world_ids,
        ["world:site:unobserved-activity"]
    );
    let duties: Vec<_> = pending.into_iter().map(ObligationId::as_str).collect();
    assert_eq!(reply.obligation_ids, duties);
    let price = reply.receipt_full_bytes;
    assert!(price > 0);
    assert!(matches!(
        reply.check_hydration_budget(price - 1),
        Err(CompactWireError::HydrationOverBudget { .. })
    ));
    assert_eq!(reply.check_hydration_budget(price)?, price);
    let full = read(&[
        "--hydrate-compact",
        &wire,
        "--max-hydration-bytes",
        &price.to_string(),
    ])?;
    assert_eq!(full.len(), price);
    assert_eq!(
        full,
        read(&["--view", "pulse", "--full", "--budget-tokens", "300"])?
    );
    reply.verify_hydrated_full_reply(&full)?;
    Ok(())
}

/// Price the same read with known-empty and unavailable advisory history.
/// The exact fit is measured separately after the terminal journal append.
fn verify_pulse_floors(
    root: &Path,
    inspected: &DeploymentSnapshot,
    pending: Option<&ObligationId>,
) -> TestResult {
    let view = AgentView::Pulse;
    let maximum = u64::from(view.maximum_tokens());
    assert_eq!((view.target_tokens(), maximum), (120, 300));
    let limits = OrientLimits::default();
    let principal = PrincipalId::parse("principal:commission")?;
    // AOP-003 admits metadata only. A reader that also ran the full spool
    // doctor can agree on the incident while committing to a different scope.
    let history = DeploymentHistory::read_orientation_cancellable(root, &limits, &|| false)?;
    let snapshot = history.snapshot_at(history.head())?;
    assert!(inspected.doctor_inspected && !snapshot.doctor_inspected);
    assert_eq!(
        snapshot_anchor_token(&snapshot),
        snapshot_anchor_token(inspected)
    );
    assert_eq!(snapshot.operations, inspected.operations);
    assert_eq!(snapshot.open_obligations(), inspected.open_obligations());
    verify_cold_pulse(root, &snapshot, &principal, pending, false)?;
    // The longest legal principal forces a wire refusal even though the
    // context pack fits. The reader still needs the world and exact duty.
    let longest = PrincipalId::parse(format!("principal:{}", "p".repeat(118)))?;
    verify_cold_pulse(root, &snapshot, &longest, pending, true)?;
    for loaded in [true, false] {
        let read = |source: &DeploymentSnapshot, tokens| {
            orient_deployment_with_advisories(
                source,
                &OrientRequest {
                    view,
                    principal: principal.clone(),
                    budget_tokens: Some(tokens),
                },
                &limits,
                if loaded { Some(&[]) } else { None },
            )
        };
        let admitted = read(&snapshot, maximum)?;
        let floor = admitted.publication.required_context_tokens()?;
        assert!((2..=maximum).contains(&floor));
        for source in [&snapshot, inspected] {
            for budget_tokens in [floor - 1, maximum + 1] {
                assert!(matches!(
                    read(source, budget_tokens),
                    Err(OrientError::ContextBudgetExceeded {
                        view: AgentView::Pulse,
                        budget_tokens: refused
                    }) if refused == budget_tokens
                ));
            }
        }
        let exact = read(&snapshot, floor)?;
        let full = read(inspected, floor)?;
        for (source, result) in [
            (&snapshot, &admitted),
            (&snapshot, &exact),
            (inspected, &full),
        ] {
            let p = &result.publication;
            let receipt = &p.compression_receipt;
            assert_eq!(p.verify()?, p.publication_digest);
            assert_eq!(receipt.source_anchor, snapshot.anchor);
            assert_eq!(receipt.target_tokens, result.target_tokens);
            assert_eq!(receipt.actual_bytes, p.context_pack.encoded_bytes());
            assert!(receipt.critical_preservation.is_lossless());
            assert_eq!(result.consumed.bytes, source.bytes_read);
            assert_eq!(result.consumed.storage_operations, source.files_read);
            assert_eq!(result.open_obligations, pending.cloned().as_slice());
            assert!(p.context_pack.items.iter().any(|i| {
                i.kind == "frame" && i.content.contains("Advisory memory unavailable") != loaded
            }));
        }
        let bytes: u64 = exact
            .publication
            .context_pack
            .items
            .iter()
            .map(fss_core::ContextItem::reference_token_bytes)
            .sum();
        assert_eq!(floor, bytes.div_ceil(4));
        assert_eq!(exact.consumed.tokens, floor);
        let full_pack = &full.publication.context_pack;
        let wire_pack = &exact.publication.context_pack;
        assert_eq!(full_pack.items, wire_pack.items);
        assert_eq!(full.consumed.tokens, floor);
        assert_ne!(full_pack.pack_digest, wire_pack.pack_digest);
        assert_ne!(
            full_pack.compression_receipt_id,
            wire_pack.compression_receipt_id
        );
        println!(
            "RC_T104_FLOOR {} {} {floor} {bytes} {} {} {} {} {} {} {}",
            if pending.is_some() {
                "pending"
            } else {
                "verified"
            },
            if loaded { "loaded" } else { "unavailable" },
            exact.publication.compression_receipt.actual_bytes,
            exact.consumed.bytes,
            exact.consumed.storage_operations,
            wire_pack.pack_digest,
            wire_pack.compression_receipt_id,
            full_pack.pack_digest,
            full_pack.compression_receipt_id,
        );
    }
    Ok(())
}

// A cached test can outlive the export it was compiled under. Check the
// currently selected peer and model before giving the receiver any work.
fn check_fixture(path: &Path, expected: ContentDigest, size: u64) -> TestResult {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err("not a regular commissioning input".into());
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(size.checked_add(1).ok_or("invalid fixture bound")?)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != size || ContentDigest::sha256(&bytes) != expected {
        return Err("commissioning input changed".into());
    }
    Ok(())
}

fn commissioning_inputs(repo: &Path) -> TestResult {
    if std::env::var_os("FSS_RC_T121_CHROMIUM").is_some() {
        for (path, bytes) in [
            (
                "tests/test_dashboard_browser.py",
                include_bytes!("../../../tests/test_dashboard_browser.py").as_slice(),
            ),
            (
                "tests/test_dashboard_http.py",
                include_bytes!("../../../tests/test_dashboard_http.py").as_slice(),
            ),
        ] {
            check_fixture(
                &repo.join(path),
                ContentDigest::sha256(bytes),
                bytes.len() as u64,
            )?;
        }
    }
    for (path, bytes) in [
        (
            "scripts/e2e/rc_standing.py",
            include_bytes!("../../../scripts/e2e/rc_standing.py").as_slice(),
        ),
        (
            "scripts/e2e/rc_site.py",
            include_bytes!("../../../scripts/e2e/rc_site.py").as_slice(),
        ),
        (
            "scripts/e2e/rc_pulse_widths.py",
            include_bytes!("../../../scripts/e2e/rc_pulse_widths.py").as_slice(),
        ),
        (
            "scripts/verify_agent_reply.py",
            include_bytes!("../../../scripts/verify_agent_reply.py").as_slice(),
        ),
    ] {
        check_fixture(
            &repo.join(path),
            ContentDigest::sha256(bytes),
            bytes.len() as u64,
        )?;
    }
    check_fixture(
        &repo.join("models/yolox-nano/yolox_nano.fmpk"),
        ContentDigest::parse(
            "sha256:5b6568750faa375de3742e5eb310fbd4e22ff26e1ba727f193b79ab984a68c74",
        )?,
        3_746_286,
    )
}

// Observe the two sides of the existing lab proof without passing any
// verification authority, sender inputs or private journal data to a UI.
fn observe_dashboard(
    repo: &Path,
    bins: &Path,
    site: &Path,
    receiver: &json_input::Value,
    snapshot: &DeploymentSnapshot,
    prior: Option<ContentDigest>,
) -> TestResult<Option<ContentDigest>> {
    use fss_reference::agent_orient::StandingCoverage;
    let Some(browser) = std::env::var_os("FSS_RC_T121_CHROMIUM") else {
        assert!(prior.is_none());
        return Ok(None);
    };
    let browser = PathBuf::from(browser);
    if !browser.is_absolute() || !browser.is_file() {
        return Err("expected an absolute Chromium executable path".into());
    }
    let StandingCoverage::Verified(journal) = snapshot.standing_coverage else {
        return Err("no journal to compare with the dashboard".into());
    };
    let [operation] = snapshot.operations.as_slice() else {
        return Err("expected exactly one laboratory operation".into());
    };
    let phase = if prior.is_some() {
        "verified"
    } else {
        "pending"
    };
    let mut command = Command::new("python3");
    command
        .current_dir(repo)
        .args(["-B", "tests/test_dashboard_browser.py", "--chromium"])
        .arg(browser)
        .arg("--prefix")
        .arg(bins)
        .arg("--t22-site")
        .arg(site)
        .args(["--expected", phase]);
    if !bins.join("fss-dashboard").try_exists()? {
        command.arg("--cargo-shim");
    }
    if prior.is_some() {
        command
            .arg("--replay-into")
            .arg(site.with_file_name("read-only-replay"));
    }
    let output = command.output()?;
    if !output.status.success() || output.stdout.len() > 4096 {
        // A failed browser assertion can contain the complete private page.
        // Expose only a source line for the pinned harness.
        let line = String::from_utf8_lossy(&output.stderr)
            .lines()
            .rev()
            .find_map(|text| {
                text.split_once("test_dashboard_browser.py\", line ")?
                    .1
                    .split(',')
                    .next()?
                    .parse::<u32>()
                    .ok()
            })
            .unwrap_or_default();
        eprintln!("RC_T121_REFUSED {phase} {line}");
        return Err("commissioned dashboard check failed".into());
    }
    let mut rows = std::str::from_utf8(&output.stdout)?.lines();
    let frame = json_input::parse(rows.next().ok_or("missing dashboard frame")?)?;
    let values = frame.object().ok_or("invalid dashboard frame")?;
    let number = |item: &json_input::Value| -> TestResult<u64> {
        Ok(item
            .integer()
            .ok_or("expected an integer measurement")?
            .try_into()?)
    };
    let sequence = snapshot.position.commit_sequence;
    let authority = snapshot.anchor.state_root;
    let receipt = operation.receipt_digest();
    let count = number(&values["open"])?;
    assert_eq!(count, u64::from(prior.is_none()));
    assert_eq!(number(&values["sequence"])?, sequence);
    assert_eq!(
        values["authority"].text(),
        Some(authority.to_text().as_str())
    );
    assert_eq!(values["standing"].text(), Some(journal.to_text().as_str()));
    assert_eq!(values["receipt"].text(), Some(receipt.to_text().as_str()));
    assert!(
        values
            .get("programs")
            .is_some_and(|p| Some(p) == receiver.object().and_then(|r| r.get("binaries")))
    );
    let bytes = number(&values["metadata_bytes"])?;
    let attempts = number(&values["attempts"])?;
    let projected = number(&values["projection_bytes"])?;
    let probes = number(&values["projection_attempts"])?;
    let reply = number(&values["mcp_brief_bytes"])?;
    assert!(bytes > 0 && attempts > 0 && reply > 0);
    assert!(
        bytes.saturating_add(projected) <= 256 * 1024 * 1024
            && attempts.saturating_add(probes) <= 65_536
    );
    println!(
        "RC_T121_FRAME {phase} {sequence} {authority} {journal} {receipt} {count} {bytes} {attempts} {projected} {probes} {reply}"
    );
    if let Some(pending) = prior {
        let stream = json_input::parse(rows.next().ok_or("missing stream observation")?)?;
        let values = stream.object().ok_or("invalid stream observation")?;
        assert_ne!(pending, journal);
        assert_eq!(number(&values["sequence"])?, sequence);
        assert_eq!(number(&values["connections"])?, 1);
        assert_eq!(values["pending"].text(), Some(pending.to_text().as_str()));
        assert_eq!(values["verified"].text(), Some(journal.to_text().as_str()));
        assert_eq!(
            values["observations"],
            json_input::parse(r#"["unknown",1,"unavailable",0]"#)?
        );
        let invalidated = number(&values["invalidation_ms"])?;
        let recovered = number(&values["recovery_ms"])?;
        println!("RC_T121_STREAM {sequence} {pending} {journal} {invalidated} {recovered}");
    }
    assert!(rows.next().is_none());
    Ok(Some(journal))
}

fn safe_receiver_failure(stderr: &[u8]) -> Option<String> {
    if stderr.len() > 112 {
        return None;
    }
    let line = std::str::from_utf8(stderr).ok()?;
    let parts = line.split_ascii_whitespace().collect::<Vec<_>>();
    let (stage, code, identity) = match parts.as_slice() {
        ["RC_T22_REFUSED", "executable_set_changed"] => {
            return Some("RC_T22_REFUSED executable_set_changed".to_owned());
        }
        [
            "RC_T22_REFUSED",
            "orient",
            view @ ("pulse" | "brief"),
            code,
            identity,
        ] if matches!(
            *identity,
            "ERR-AGENT-CONTEXT-INCOMPLETE-001" | "UNCLASSIFIED"
        ) =>
        {
            (format!("orient {view}"), *code, *identity)
        }
        ["RC_T22_REFUSED", "commission", code, identity]
            if matches!(
                *identity,
                "ERR-CLI-MALFORMED-VALUE-001"
                    | "ERR-QUICKSTART-IO-001"
                    | "ERR-QUICKSTART-MODEL-001"
                    | "ERR-QUICKSTART-SECRET-001"
                    | "ERR-QUICKSTART-EXISTS-001"
                    | "UNCLASSIFIED"
            ) =>
        {
            ("commission".to_owned(), *code, *identity)
        }
        ["RC_T22_REFUSED", stage, code, "UNCLASSIFIED"]
            if matches!(
                *stage,
                "inputs"
                    | "disconnected"
                    | "receiver"
                    | "evidence"
                    | "pricing"
                    | "restart"
                    | "resumed"
                    | "recovery"
            ) =>
        {
            ((*stage).to_owned(), *code, "UNCLASSIFIED")
        }
        _ => return None,
    };
    let exit = code.parse::<i32>().ok()?;
    (exit != 0).then(|| format!("RC_T22_REFUSED {stage} {exit} {identity}"))
}

#[test]
fn receiver_refuses_missing_and_changed_inputs_and_only_reports_bounded_stages() -> TestResult {
    let temp = scratch()?;
    let path = temp.0.join("fixture");
    let expected = ContentDigest::sha256(b"good");
    assert!(check_fixture(&path, expected, 4).is_err());
    fs::write(&path, b"good")?;
    check_fixture(&path, expected, 4)?;
    assert!(check_fixture(&path, ContentDigest::sha256(b"edit"), 4).is_err());
    assert!(check_fixture(&path, expected, 3).is_err());
    assert!(check_fixture(&path, expected, 5).is_err());
    assert!(commissioning_inputs(&temp.0).is_err());
    for line in [
        "RC_T22_REFUSED commission 2 ERR-CLI-MALFORMED-VALUE-001",
        "RC_T22_REFUSED orient pulse 2 ERR-AGENT-CONTEXT-INCOMPLETE-001",
        "RC_T22_REFUSED receiver 1 UNCLASSIFIED",
        "RC_T22_REFUSED evidence 1 UNCLASSIFIED",
        "RC_T22_REFUSED restart 1 UNCLASSIFIED",
    ] {
        assert_eq!(
            safe_receiver_failure(line.as_bytes()).as_deref(),
            Some(line)
        );
        assert!(safe_receiver_failure(format!("{line}\nprivate").as_bytes()).is_none());
    }
    for line in [
        "RC_T22_REFUSED receiver 0 UNCLASSIFIED",
        "RC_T22_REFUSED orient brief 0 UNCLASSIFIED",
        "RC_T22_REFUSED commission 0 UNCLASSIFIED",
        "RC_T22_REFUSED orient arbitrary 1 UNCLASSIFIED",
        "RC_T22_REFUSED receiver 9999999999999 UNCLASSIFIED",
        "RC_T22_REFUSED receiver 2 ERR-CLI-MALFORMED-VALUE-001",
        "RC_T22_REFUSED private 1 UNCLASSIFIED",
        "RC_T22_REFUSED receiver 1 private",
        "RC_T22_REFUSED orient pulse 1 private",
    ] {
        assert!(safe_receiver_failure(line.as_bytes()).is_none());
    }
    Ok(())
}

#[test]
#[ignore = "RC-T22 explicitly runs the local Python, OpenSSL and FFmpeg lab peers with both built binaries"]
fn authenticated_one_camera_receipt_survives_restart_and_reconciles() -> TestResult {
    let temp = scratch()?;
    let root = temp.0.join("site");
    let repo = std::env::var_os("CARGO_MANIFEST_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from)
        .join("../..");
    if commissioning_inputs(&repo).is_err() {
        eprintln!("RC_T22_REFUSED inputs 1 UNCLASSIFIED");
        return Err("missing or altered commissioning inputs".into());
    }
    let bins = Path::new(env!("CARGO_BIN_EXE_fss"))
        .parent()
        .ok_or("missing binary path")?;
    let rgb = person::person_scene(Some(180));
    assert_eq!(person::PERSON_SCENE_DIMENSIONS, [360, 640]);
    fs::write(temp.0.join("scene.rgb"), rgb.repeat(5))?;
    let receiver = Command::new("python3")
        .current_dir(&repo)
        .args(["-B", "scripts/e2e/rc_standing.py"])
        .arg(bins)
        .arg(&temp.0)
        .output()?;
    if !receiver.status.success() {
        // Never relay the raw output of the receiver or its subprocesses.
        if let Some(message) = safe_receiver_failure(&receiver.stderr) {
            eprintln!("{message}");
        }
        return Err("loopback receiver failed".into());
    }
    assert!(receiver.stderr.is_empty());
    let summary = std::str::from_utf8(&receiver.stdout)?.trim();
    let parsed = json_input::parse(summary)?;
    let values = parsed.object().ok_or("missing receiver report")?;
    let text = |key: &str| {
        values
            .get(key)
            .and_then(json_input::Value::text)
            .ok_or("missing receipt field")
    };
    let proof = ContentDigest::parse(text("transcript")?)?;
    let event_root = ContentDigest::parse(text("event_root")?)?;
    let revision = ContentDigest::parse(text("revision_digest")?)?;
    let event = text("event_id")?;
    assert_eq!(event, format!("evt:single:{}", &revision.to_text()[7..31]));
    let witness = values["witness"].object().ok_or("missing model witness")?;
    let hash = |key: &str| ContentDigest::parse(witness[key].text().unwrap_or_default());
    let mut binding = CanonicalEncoder::new();
    binding.text("single_sensor_witness");
    binding.text(text("sensor")?);
    binding.u64(
        witness["stream_generation"]
            .integer()
            .ok_or("missing generation")?
            .try_into()?,
    );
    binding.u64(
        witness["frame_sequence"]
            .integer()
            .ok_or("missing sequence")?
            .try_into()?,
    );
    binding.digest(hash("source_digest")?);
    binding.digest(hash("frame_receipt")?);
    binding.digest(hash("epoch_receipt")?);
    binding.i128(
        witness["received_ns"]
            .text()
            .ok_or("missing time")?
            .parse()?,
    );
    binding.text("unknown_presence");
    binding.text("zone:entry");
    assert_eq!(ContentDigest::sha256(&binding.finish()), revision);
    assert_ne!(hash("inference_digest")?, ContentDigest::sha256(&[]));

    let manifest = SiteManifest::from_file(root.join("site.json"))?;
    let [rule] = manifest.alert_rules.as_slice() else {
        return Err("expected a single rule".into());
    };
    assert!(rule.has_valid_approval());
    assert_eq!(rule.rule_id, text("rule")?);
    assert_eq!(
        manifest.detector_package_digest,
        Some(ContentDigest::parse(format!(
            "sha256:{}",
            text("model_sha256")?
        ))?)
    );
    let history = DeploymentHistory::read(&root, &OrientLimits::default())?;
    let head = history.head();
    assert!(head.commit_sequence <= 128);
    let mut anchor = head;
    let mut found = false;
    for seq in 1..=head.commit_sequence {
        anchor.commit_sequence = seq;
        if history
            .roots_at(anchor)
            .is_some_and(|(a, _, _)| a.state_root == event_root)
        {
            found = true;
            break;
        }
    }
    assert!(found, "notification did not name a committed site state");

    // Independently reconstruct the standing operation identity and the
    // rule approval over the exact request. A valid signature alone is insufficient.
    let mut identity = CanonicalEncoder::new();
    identity.text(&rule.rule_id);
    identity.text(&rule.webhook_url);
    identity.text(event);
    identity.u64(1);
    identity.digest(revision);
    let digest = ContentDigest::sha256(&identity.finish()).to_text();
    assert_eq!(
        text("operation")?,
        format!("op:standing:{}", &digest[7..39])
    );
    let path = root.join("effects/standing_alerts.fssj");
    let mut journal = DurableEffectJournal::open_existing_exclusive_bounded(&path, 1024 * 1024)?;
    let mut ops = journal.operations();
    let accepted = ops.next().ok_or("missing standing receipt")?.clone();
    assert!(ops.next().is_none());
    drop(ops);
    let id = &accepted.intent.operation_id;
    assert_eq!(id.as_str(), text("operation")?);
    assert_eq!(accepted.state, EffectState::AdapterAccepted);
    let pending = history.snapshot_at(head)?;
    let before =
        AnchorToken::parse(&snapshot_anchor_token(&pending)).ok_or("missing standing token")?;
    assert_eq!(resolve_anchor(&history, &before), Ok(head));
    assert_eq!(pending.open_obligations().len(), 1);
    assert_eq!(&pending.open_obligations()[0].operation_id, id);
    assert_eq!(pending.operations, vec![accepted.clone()]);
    verify_dashboard(&root, &pending)?;
    let pending_journal = observe_dashboard(&repo, bins, &root, &parsed, &pending, None)?;
    verify_pulse_floors(
        &root,
        &pending,
        Some(&pending.open_obligations()[0].obligation_id),
    )?;
    let widths = widths::Probe::requested(&repo, bins, &temp.0, &parsed)?;
    let original_quotes = widths
        .as_ref()
        .map(|probe| probe.observe("pending", &pending, &[]))
        .transpose()?;
    // Branch a synthetic compiler input only. A second pending obligation
    // cannot borrow the one-to-one encoding or silently displace the first.
    let mut multiple = pending.clone();
    let mut another = multiple.open_obligations()[0].clone();
    another.obligation_id = ObligationId::parse("ob:standing:second-independent-duty")?;
    multiple.obligations.push(another);
    let read = |view| {
        orient_deployment_with_advisories(
            &multiple,
            &OrientRequest {
                view,
                principal: PrincipalId::parse("principal:commission")?,
                budget_tokens: None,
            },
            &OrientLimits::default(),
            Some(&[]),
        )
    };
    assert!(matches!(
        read(AgentView::Pulse),
        Err(OrientError::ContextBudgetExceeded {
            view: AgentView::Pulse,
            budget_tokens: 300
        })
    ));
    let recovered = read(AgentView::Brief)?;
    recovered.publication.verify()?;
    assert_eq!(recovered.open_obligations.len(), 2);
    for debt in multiple.open_obligations() {
        assert!(recovered.publication.context_pack.items.iter().any(|item| {
            item.kind == "at_risk"
                && item.content.contains(debt.obligation_id.as_str())
                && item.content.contains(id.as_str())
        }));
    }
    let limited = OrientLimits {
        max_journal_bytes: usize::try_from(fs::metadata(&path)?.len())? - 1,
        ..OrientLimits::default()
    };
    assert!(DeploymentHistory::read(&root, &limited).is_err());
    for view in ["pulse", "brief"] {
        let response = Command::new(env!("CARGO_BIN_EXE_fss"))
            .args(["orient", "--view", view, "--full", "--json", "--root"])
            .arg(&root)
            .args(["--principal", "principal:commission"])
            .output()?;
        assert!(response.status.success(), "orientation failed for {view}");
        let rendered = String::from_utf8(response.stdout)?;
        assert!(rendered.contains(pending.open_obligations()[0].obligation_id.as_str()));
        assert!(!rendered.contains(&rule.webhook_url));
    }
    assert_eq!(
        accepted.receipt_digest().to_text(),
        text("accepted_receipt")?
    );
    let mut permit = CanonicalEncoder::new();
    permit.digest(rule.approval_digest);
    permit.digest(accepted.intent.request_digest);
    assert_eq!(
        ContentDigest::sha256(&permit.finish()),
        accepted.intent.precondition_digest
    );
    let now = TimestampNs(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_nanos()
            .try_into()?,
    );
    let verified = reconcile_notification_verified(&mut journal, id, proof, now, now)?;
    assert_eq!(verified.state, EffectState::Verified);
    let obligations: Vec<_> = journal.obligations().collect();
    assert_eq!(obligations.len(), 1);
    assert_eq!(obligations[0].state, ObligationState::Verified);
    drop(journal);

    assert!(history.snapshot_at(head).is_err());
    let reloaded = DeploymentHistory::read(&root, &OrientLimits::default())?;
    assert_eq!(reloaded.head(), head);
    assert!(resolve_anchor(&reloaded, &before).is_err());
    let reconciled = reloaded.snapshot_at(head)?;
    assert!(reconciled.open_obligations().is_empty());
    assert_eq!(reconciled.operations, vec![verified.clone()]);
    assert_ne!(pending.effect_journal_root, reconciled.effect_journal_root);
    verify_dashboard(&root, &reconciled)?;
    observe_dashboard(&repo, bins, &root, &parsed, &reconciled, pending_journal)?;
    verify_pulse_floors(&root, &reconciled, None)?;
    if let Some(probe) = widths {
        probe.observe(
            "verified",
            &reconciled,
            &original_quotes.ok_or("lost pending quotes")?,
        )?;
        probe.disconnected()?;
    }
    let reread = inspect_deployment_status(&root, &StatusLimits::default())?;
    assert!(reread.snapshot.operations.is_empty());
    assert_eq!(reread.snapshot.position, head);
    let standing = reread.standing.ok_or("lost verified operation")?;
    assert_eq!(standing.operations.len(), 1);
    assert_eq!(
        standing.operations[0].receipt_digest(),
        verified.receipt_digest()
    );
    let status = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["status", "--json", "--root"])
        .arg(&root)
        .output()?;
    assert!(status.status.success());
    let rendered = std::str::from_utf8(&status.stdout)?;
    assert!(rendered.contains(&verified.receipt_digest().to_text()));
    assert!(rendered.contains("\"unresolved\":0"));
    assert!(!rendered.contains(&rule.webhook_url));
    println!("RC_T22_SITE {summary}");
    println!(
        "RC_T22_VERIFIED {} {} {} {}",
        anchor.commit_sequence,
        accepted.intent.precondition_digest,
        accepted.intent.request_digest,
        verified.receipt_digest()
    );
    Ok(())
}
