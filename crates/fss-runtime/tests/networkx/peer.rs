#![forbid(unsafe_code)]
//! Synchronous, disposable lab adapter. One bounded argv holds the public synthetic
//! recipes, so a peer that won't read stdin cannot deadlock its owner.
use super::Result;
use fss_core::{
    BudgetVector, ContentDigest, OperationId, RegionId, RegionKind, RootAuthoritySpec, TimestampNs,
};
use fss_runtime::{
    authority::AuthorityCx,
    lab::{LabError, LabOracleExecutor, LabSession},
};
use std::{
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
};

const NAME: &str = "lab:networkx-3.6.1:fss-166:v1";
const REQUEST: usize = 96 * 1024;
const RESPONSE: u64 = 512 * 1024;
const PROGRAM: &str = include_str!("oracle.py");

struct Peer {
    package: PathBuf,
    script: &'static str,
}

impl LabOracleExecutor for Peer {
    fn run_oracle(&mut self, input: &[u8]) -> std::result::Result<Vec<u8>, String> {
        if input.is_empty() || input.len() > REQUEST || !input.is_ascii() {
            return Err("invalid recipe envelope".into());
        }
        let recipe = std::str::from_utf8(input).map_err(|_| "non-UTF8 recipe")?;
        let mut child = Command::new("/usr/bin/timeout")
            .env_clear()
            .args([
                "-k",
                "1",
                "15",
                "/usr/bin/prlimit",
                "--as=402653184",
                "--cpu=10",
                "--nofile=48",
                "--",
                "/usr/bin/bwrap",
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--clearenv",
                "--ro-bind",
                "/usr/lib",
                "/usr/lib",
                "--symlink",
                "usr/lib",
                "/lib",
                "--ro-bind",
                "/usr/lib64",
                "/usr/lib64",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--ro-bind",
                "/usr/bin/python3",
                "/usr/bin/python3",
                "--dev",
                "/dev",
                "--ro-bind",
            ])
            .arg(&self.package)
            .args([
                "/p/networkx",
                "--chdir",
                "/",
                "--",
                "/usr/bin/python3",
                "-I",
                "-S",
                "-B",
                "-X",
                "pycache_prefix=/empty",
                "-c",
                self.script,
                recipe,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "lab launcher unavailable")?;
        let mut answer = Vec::new();
        // Drop the pipe and always reap, even if the response overflows or the read fails.
        let read = child
            .stdout
            .take()
            .map(|pipe| pipe.take(RESPONSE + 1).read_to_end(&mut answer));
        let status = child.wait().map_err(|_| "could not reap lab launcher")?;
        if !status.success() {
            return Err(format!("isolated oracle refused or failed ({status})"));
        }
        if !matches!(read, Some(Ok(_)))
            || answer.len() as u64 > RESPONSE
            || !answer.ends_with(b"\n")
            || !answer.is_ascii()
        {
            return Err("invalid or truncated response".into());
        }
        Ok(answer)
    }
}

fn peer() -> Result<Peer> {
    let package = PathBuf::from(
        std::env::var_os("FSS_NETWORKX_PACKAGE")
            .ok_or("set FSS_NETWORKX_PACKAGE to the pinned networkx directory")?,
    )
    .canonicalize()?;
    if !package.ends_with("networkx") || !package.join("__init__.py").is_file() {
        return Err("expected a NetworkX package directory".into());
    }
    Ok(Peer {
        package,
        script: PROGRAM,
    })
}

fn consult(executor: Peer, input: &str, cancel: bool) -> Result<String> {
    let budgets = BudgetVector::builder()
        .bytes(REQUEST as u64 + RESPONSE)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: "trace:fss-166".into(),
        operation_id: OperationId::parse("op:fss-166")?,
        principal: "principal:graph-lab".into(),
        capabilities: vec!["CAP-AGENT-EXPLAIN-001".into()],
        deadline: None,
        priority: 10,
        budgets,
        privacy_scope: "privacy:synthetic-only".into(),
        retention_scope: "retention:lab".into(),
        anchor_universe: ContentDigest::sha256(input.as_bytes()),
        generation: 1,
    };
    let (cx, mut tree) = AuthorityCx::root(
        spec,
        RegionId::new("region:graph-lab")?,
        RegionKind::Process,
        budgets,
        TimestampNs(1),
    )?;
    let mut session = LabSession::seal(
        &cx,
        &mut tree,
        executor,
        NAME,
        OperationId::parse("op:graph-differential")?,
    )?;
    if cancel {
        session.request_drain();
    }
    let output = session.consult(&cx, &tree, input.as_bytes());
    session.request_drain();
    let finalized = session.finalize(&mut tree, &cx)?;
    assert!(finalized.drained && cx.finalize_report(&tree)?.is_empty());
    let output = output?;
    assert_eq!(output.taint.oracle, NAME);
    assert_eq!(output.taint.consultations, 1);
    assert_eq!(finalized.consultations, 1);
    Ok(String::from_utf8(output.bytes)?)
}

pub(super) fn run(input: &str) -> Result<String> {
    consult(peer()?, input, false)
}

pub(super) fn faults() -> Result {
    let valid = "v1|path|0|ALG-BRIDGE-001|2|0,1,1";
    assert!(matches!(
        consult(peer()?, valid, true)
            .err()
            .and_then(|e| e.downcast::<LabError>().ok())
            .as_deref(),
        Some(LabError::AlreadyDraining { .. })
    ));
    for recipe in [
        "",
        "v2|path|0|ALG-BRIDGE-001|0|",
        "v1|path|0|ALG-BRIDGE-001|2|0,2,1",
        "v1|path|0|ALG-BRIDGE-001|2|0,1,1;0,1,1",
        &format!("{valid}\n{valid}"),
        &"x".repeat(REQUEST + 1),
    ] {
        assert!(run(recipe).is_err());
    }
    for script in [
        "raise SystemExit(7)",
        "print('partial', end='')",
        "print('x' * 524288)",
    ] {
        assert!(consult(Peer { script, ..peer()? }, valid, false).is_err());
    }
    assert_eq!(run(valid)?, "path|0|ALG-BRIDGE-001||n00-n01\n");
    Ok(())
}
