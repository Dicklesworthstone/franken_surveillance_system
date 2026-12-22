#![forbid(unsafe_code)]
//! Real native deployment readback: the UI must not initialize, repair or rewrite custody.
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{BudgetVector, ContentDigest, ContextAuthority, OperationId, RootAuthoritySpec};
use fss_reference::{ReferenceDeployment, ReplayCx, ReplayIoAuthority};

type Test = Result<(), Box<dyn Error>>;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, Box<dyn Error>> {
        let root = std::env::temp_dir().join(format!(
            "fss-dashboard-contract-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&root)?;
        Ok(Self(root))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn context(directory: &Directory) -> Result<ReplayCx, Box<dyn Error>> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:dashboard-test".to_owned(),
        operation_id: OperationId::parse("operation:dashboard-test")?,
        principal: "operator:dashboard-test".to_owned(),
        capabilities: vec![fss_reference::ADP_REPLAY_ROW_ID.to_owned()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".to_owned(),
        retention_scope: "retention:ephemeral".to_owned(),
        anchor_universe: ContentDigest::sha256(b"dashboard test anchor"),
        generation: 1,
    })?;
    Ok(ReplayCx::new(ReplayIoAuthority::from_context_authority(
        &authority,
        directory.0.join("scratch"),
    )?))
}
fn inventory(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>, Box<dyn Error>> {
    fn visit(root: &Path, dir: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) -> Test {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                result.insert(path.strip_prefix(root)?.to_owned(), Vec::new());
                visit(root, &path, result)?;
            } else {
                result.insert(path.strip_prefix(root)?.to_owned(), fs::read(&path)?);
            }
        }
        Ok(())
    }
    let mut result = BTreeMap::new();
    visit(root, root, &mut result)?;
    Ok(result)
}
fn snapshot(root: &Path, site: &str) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-dashboard",
    ))
    .arg("--snapshot")
    .arg("--root")
    .arg(root)
    .args(["--site", site, "--allow-local-metadata", "yes"])
    .output()?)
}
#[test]
fn native_empty_deployment_is_read_without_new_files_or_journal_writes() -> Test {
    let directory = Directory::new()?;
    let root = directory.0.join("deployment");
    let cx = context(&directory)?;
    drop(ReferenceDeployment::open(
        &root,
        "site:dashboard-test",
        &cx,
    )?);
    let before = inventory(&root)?;
    for _ in 0..2 {
        let output = snapshot(&root, "site:dashboard-test")?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body = String::from_utf8(output.stdout)?;
        for field in [
            "\"format\":\"fss.operator_dashboard.v1\"",
            "\"demo\":false",
            "\"site\":\"site:dashboard-test\"",
            "\"events\":[]",
            "\"imports\":[]",
            "\"openObligations\":\"unknown\"",
            "\"indeterminateOperations\":\"unknown\"",
            "\"observedOpenObligations\":0",
            "\"observedIndeterminateOperations\":0",
            "\"standingCoverage\":\"separate\"",
            "\"standingDigest\":null",
        ] {
            assert!(body.contains(field), "missing {field}: {body}");
        }
        assert!(!body.contains("event:demo:"));
        assert_eq!(inventory(&root)?, before);
    }
    Ok(())
}
#[test]
fn retained_and_live_inventory_merge_only_identical_pending_deliveries() -> Test {
    use fss_core::{
        EffectIntent, EffectState, IdempotencyKey, ObligationId, TimestampNs, json_input,
    };
    use fss_reference::DurableEffectJournal;
    use fss_reference::notify::escalation::{NOTIFY_EFFECT_CLASS, NOTIFY_TERMINAL_PREDICATE};

    let directory = Directory::new()?;
    let root = directory.0.join("site");
    let site = "site:review";
    let created = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["quickstart", "rtsp://127.0.0.1:1/never", "--root"])
        .arg(&root)
        .args(["--site", site, "--no-model", "--json"])
        .output()?;
    assert!(created.status.success());
    let primary = root.join("effects/journal.fssj");
    let standing = root.join("effects/standing_alerts.fssj");
    let prepare = |path: &Path, number: u64, predicate: &str| -> Test {
        let mut writer = DurableEffectJournal::open_exclusive(path)?;
        let id = OperationId::parse(format!("op:standing:{number:032x}"))?;
        let binding = ContentDigest::sha256(id.as_str().as_bytes()).to_text();
        writer.prepare(
            EffectIntent {
                operation_id: id,
                idempotency_key: IdempotencyKey::parse(format!("idem:standing:{number:032x}"))?,
                effect_class: NOTIFY_EFFECT_CLASS.to_owned(),
                request_digest: ContentDigest::sha256(&number.to_be_bytes()),
                precondition_digest: ContentDigest::sha256(b"fixture permit"),
            },
            ObligationId::parse(format!("ob:standing:{}", &binding[7..39]))?,
            predicate,
            TimestampNs(i128::from(number)),
        )?;
        Ok(())
    };
    let commit_first = |path: &Path| -> Test {
        let mut writer = DurableEffectJournal::open_exclusive(path)?;
        writer.transition(
            &OperationId::parse(format!("op:standing:{:032x}", 1))?,
            EffectState::Committed,
            TimestampNs(3),
            None,
            None,
        )?;
        Ok(())
    };
    enum Expected {
        Unknown(i128),
        Verified(i128),
        Refused,
    }
    let assert_views = |expected: Expected| -> Test {
        let before = inventory(&root)?;
        let retained = snapshot(&root, site)?;
        let live = Command::new(fss_cli::multicall::test_shim_path(
            env!("CARGO_BIN_EXE_fss"),
            "fss-dashboard",
        ))
        .args(["--live", "--snapshot", "--root"])
        .arg(&root)
        .args(["--site", site, "--allow-local-metadata", "yes"])
        .output()?;
        assert_eq!(inventory(&root)?, before);
        for (output, key, total, subtotal) in [
            (
                retained,
                "counts",
                "openObligations",
                "observedOpenObligations",
            ),
            (
                live,
                "obligations_and_holds",
                "open_obligations",
                "observed_open_obligations",
            ),
        ] {
            let observed = match expected {
                Expected::Refused => {
                    assert!(
                        !output.status.success() && output.stdout.is_empty(),
                        "{key}"
                    );
                    continue;
                }
                Expected::Unknown(n) | Expected::Verified(n) => n,
            };
            assert!(output.status.success(), "{key}");
            let parsed = json_input::parse(std::str::from_utf8(&output.stdout)?)?;
            let panel = parsed.object().ok_or("frame")?[key]
                .object()
                .ok_or("pane")?;
            assert_eq!(panel[subtotal].integer(), Some(observed));
            if matches!(expected, Expected::Verified(_)) {
                assert_eq!(panel[total].integer(), Some(observed));
            } else {
                assert_eq!(panel[total].text(), Some("unknown"));
            }
        }
        Ok(())
    };
    prepare(&primary, 1, NOTIFY_TERMINAL_PREDICATE)?;
    assert_views(Expected::Unknown(1))?;
    prepare(&standing, 1, NOTIFY_TERMINAL_PREDICATE)?;
    assert_views(Expected::Verified(1))?;
    prepare(&standing, 2, NOTIFY_TERMINAL_PREDICATE)?;
    assert_views(Expected::Verified(2))?;
    commit_first(&primary)?;
    assert_views(Expected::Refused)?;
    // Match both copies again before testing an unsupported terminal condition.
    commit_first(&standing)?;
    assert_views(Expected::Verified(2))?;
    prepare(&standing, 3, "accepted_at_adapter")?;
    assert_views(Expected::Refused)?;
    Ok(())
}

#[test]
fn wrong_site_and_damaged_layout_never_substitute_demo_or_repair_the_root() -> Test {
    let directory = Directory::new()?;
    let root = directory.0.join("deployment");
    let cx = context(&directory)?;
    drop(ReferenceDeployment::open(
        &root,
        "site:dashboard-test",
        &cx,
    )?);
    let before = inventory(&root)?;
    let output = snapshot(&root, "site:another-site")?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(inventory(&root)?, before);
    fs::write(root.join("LAYOUT"), b"deliberately damaged layout\n")?;
    let damaged = inventory(&root)?;
    let output = snapshot(&root, "site:dashboard-test")?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(inventory(&root)?, damaged);
    Ok(())
}
#[test]
fn missing_deployment_is_not_created_and_demo_cannot_select_one() -> Test {
    let directory = Directory::new()?;
    let root = directory.0.join("not-present");
    let output = snapshot(&root, "site:dashboard-test")?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!root.exists());
    let output = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-dashboard",
    ))
    .args(["--demo", "--snapshot", "--root"])
    .arg(&root)
    .output()?;
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(!root.exists());
    Ok(())
}
