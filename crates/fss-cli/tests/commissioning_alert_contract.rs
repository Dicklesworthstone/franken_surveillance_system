#![forbid(unsafe_code)]
//! RC-T22 lab. The receiver process has no journal access for reconciliation.
//! It attests one signed loopback delivery, then exits before the Rust recheck.

#[path = "../../fss-reference/tests/yolox_support/person.rs"]
mod person;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use fss_core::{
    CanonicalEncoder, ContentDigest, EffectState, ObligationState, TimestampNs, json_input,
};
use fss_daemon::SiteManifest;
use fss_reference::DurableEffectJournal;
use fss_reference::agent_follow::{AnchorToken, resolve_anchor, snapshot_anchor_token};
use fss_reference::agent_orient::{DeploymentHistory, OrientLimits};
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

#[test]
#[ignore = "RC-T22 explicitly runs the local Python, OpenSSL and FFmpeg lab peers with both built binaries"]
fn authenticated_one_camera_receipt_survives_restart_and_reconciles() -> TestResult {
    let temp = scratch()?;
    let root = temp.0.join("site");
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let bins = Path::new(env!("CARGO_BIN_EXE_fss"))
        .parent()
        .ok_or("missing binary path")?;
    let rgb = person::person_scene(Some(180));
    assert_eq!(person::PERSON_SCENE_DIMENSIONS, [360, 640]);
    fs::write(temp.0.join("scene.rgb"), rgb.repeat(5))?;
    let receiver = Command::new("python3")
        .current_dir(repo)
        .args(["-B", "scripts/e2e/rc_standing.py"])
        .arg(bins)
        .arg(&temp.0)
        .output()?;
    assert!(receiver.status.success(), "loopback receiver failed");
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
