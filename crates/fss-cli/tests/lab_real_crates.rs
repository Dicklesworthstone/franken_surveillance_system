#![forbid(unsafe_code)]
//! The lab scenarios run on the real crates (fss-2h5zq.12): each report's ledger sequence,
//! anchor root and publication root are checked against the deployment the run left on disk,
//! reopened independently by this test.

use fss_core::region::{ContextAuthority, RootAuthoritySpec};
use fss_core::{
    AgentView, BudgetVector, CanonicalDecode, ContentDigest, KnowledgeState, OperationId,
    PrincipalId,
};
use fss_object::SpoolLimits;
use fss_publication::LocalPublicationLimits;
use fss_reference::agent_orient::{
    CLAIM_COVERAGE, OrientLimits, OrientRequest, orient_deployment, read_deployment,
};
use fss_reference::{ReferenceDeployment, ReplayCx};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Directory(PathBuf);
impl Directory {
    fn new(label: &str) -> TestResult<Self> {
        for n in 0..100 {
            let p = std::env::temp_dir()
                .join(format!("fss-lab-real-{label}-{}-{n}", std::process::id()));
            match std::fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("temporary directory capacity".into())
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn lab(args: &[&str], root: &Path) -> TestResult<Output> {
    Ok(Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-lab",
    ))
    .args(args)
    .arg("--root")
    .arg(root)
    .output()?)
}

/// The JSON text value of `"key":"..."`, or the number of `"key":N`.
fn field<'a>(json: &'a str, key: &str) -> TestResult<&'a str> {
    let marker = format!("\"{key}\":");
    let start = json.find(&marker).ok_or(format!("missing {key}"))? + marker.len();
    let rest = &json[start..];
    if let Some(quoted) = rest.strip_prefix('"') {
        let end = quoted.find('"').ok_or(format!("unterminated {key}"))?;
        Ok(&quoted[..end])
    } else {
        let end = rest.find([',', '}']).ok_or(format!("unterminated {key}"))?;
        Ok(&rest[..end])
    }
}

fn reopen(root: &Path) -> TestResult<ReferenceDeployment> {
    let authority = ContextAuthority::new_root(RootAuthoritySpec {
        trace_id: "trace:lab-real-crates".into(),
        operation_id: OperationId::parse("operation:lab-real-crates")?,
        principal: "operator:lab-test".into(),
        capabilities: vec!["ADP-REPLAY-001".into()],
        deadline: None,
        priority: 10,
        budgets: BudgetVector::default(),
        privacy_scope: "privacy:internal".into(),
        retention_scope: "retention:ephemeral".into(),
        anchor_universe: ContentDigest::sha256(b"fss.lab.anchor_universe.v1"),
        generation: 1,
    })?;
    let cx = ReplayCx::from_context_authority(&authority, root.to_path_buf())?;
    Ok(ReferenceDeployment::reopen(root, "site:lab", &cx)?)
}

type ExpectedScenario = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    bool,
);

/// (scenario, envelope, event disposition, absence certified, transient indeterminate,
///  knowledge absence JSON snippet, knowledge corroboration label, expects non-empty coverage gaps)
const EXPECTED: [ExpectedScenario; 6] = [
    // Quiet's complete witness is retained in a committed source coverage record and certified
    // by both readers (fss-tch7u; see `durable_reader_agrees_with_every_report`).
    (
        "quiet",
        "certified_quiet",
        "quiet",
        "true",
        "false",
        r#""absence":"certified""#,
        r#""corroboration":"not_applicable""#,
        false,
    ),
    (
        "raccoon",
        "benign_activity",
        "benign",
        "false",
        "false",
        r#""absence":{"not_certifiable":"activity_present"}"#,
        r#""corroboration":"not_applicable""#,
        false,
    ),
    (
        "intrusion",
        "corroborated_threat",
        "corroborated_threat",
        "false",
        "false",
        r#""absence":{"not_certifiable":"threat_present"}"#,
        r#""corroboration":"corroborated""#,
        false,
    ),
    (
        "sneaky",
        "protected_residual",
        "protected_residual",
        "false",
        "false",
        r#""absence":{"not_certifiable":"coverage_gap"}"#,
        r#""corroboration":"single_source""#,
        true,
    ),
    (
        "lost-ack",
        "corroborated_threat",
        "corroborated_threat",
        "false",
        "true",
        r#""absence":{"not_certifiable":"threat_present"}"#,
        r#""corroboration":"corroborated""#,
        false,
    ),
    (
        "corrupt-source",
        "protected_residual",
        "protected_residual",
        "false",
        "false",
        r#""absence":{"not_certifiable":"source_corrupt"}"#,
        r#""corroboration":"not_applicable""#,
        true,
    ),
];

#[test]
fn every_report_matches_the_deployment_it_left_on_disk() -> TestResult {
    let directory = Directory::new("disk")?;
    for (
        scenario,
        envelope,
        disposition,
        absence,
        transient,
        knowledge_absence,
        knowledge_corroboration,
        expects_gaps,
    ) in EXPECTED
    {
        let root = directory.0.join(scenario);
        let output = lab(&["run", scenario], &root)?;
        assert!(
            output.status.success(),
            "{scenario}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = String::from_utf8(output.stdout)?;
        assert_eq!(field(&report, "schema")?, "fss.lab.scenario.v2");
        assert_eq!(field(&report, "scenario")?, scenario);
        assert_eq!(field(&report, "envelope")?, envelope, "{scenario}");
        assert_eq!(
            field(&report, "event_disposition")?,
            disposition,
            "{scenario}"
        );
        assert_eq!(field(&report, "absence_certified")?, absence, "{scenario}");
        assert_eq!(
            field(&report, "transient_indeterminate")?,
            transient,
            "{scenario}"
        );
        assert!(
            report.contains(knowledge_absence),
            "{scenario}: missing expected knowledge absence {knowledge_absence} in {report}"
        );
        assert!(
            report.contains(knowledge_corroboration),
            "{scenario}: missing expected knowledge corroboration {knowledge_corroboration} in {report}"
        );
        if expects_gaps {
            assert!(
                !report.contains(r#""coverage_gaps":[]"#),
                "{scenario}: expected non-empty coverage_gaps in {report}"
            );
        } else {
            assert!(
                report.contains(r#""coverage_gaps":[]"#),
                "{scenario}: expected empty coverage_gaps in {report}"
            );
        }

        // Independently inspect the raw ledger journal and publication store before reopening the
        // full ReferenceDeployment, proving the report reflects the real crates on disk.
        let report_seq: u64 = field(&report, "ledger_sequence")?.parse()?;
        let publication = field(&report, "publication_root")?;
        let journal = fss_ledger::inspect(root.join("ledger").join("journal.fssj"))?;
        assert!(
            journal.incomplete_tail().is_none(),
            "{scenario}: unexpected incomplete ledger tail"
        );
        assert_eq!(
            journal.records().last().map(|rec| rec.sequence()),
            Some(report_seq),
            "{scenario}: raw ledger journal sequence differs from report"
        );
        {
            let limits = LocalPublicationLimits::new(
                1024,
                1024,
                1024,
                2048,
                SpoolLimits::new(4096, 64 * 1024 * 1024, 16 * 1024 * 1024, 4096),
            );
            let inspection = fss_publication::inspect(root.join("objects"), limits)?;
            assert!(
                inspection
                    .visible_roots()
                    .any(|visible| visible.root.to_string() == publication),
                "{scenario}: LocalPublication inspection does not expose publication root {publication}"
            );
        }

        // The report's identities are what the real stores hold.
        let deployment = reopen(&root)?;
        let anchor = deployment.current_anchor();
        assert_eq!(
            field(&report, "ledger_sequence")?,
            anchor.commit_sequence.to_string(),
            "{scenario}"
        );
        assert_eq!(
            field(&report, "ledger_anchor_root")?,
            anchor.state_root.to_string(),
            "{scenario}"
        );
        assert!(
            deployment
                .publisher()
                .visible_roots()
                .any(|root| root.root.to_string() == publication),
            "{scenario}: publication root {publication} is not a visible root on disk"
        );
    }
    Ok(())
}

/// `absence_certified` of every report is what the durable reader `fss orient` uses says about
/// the root the run left on disk: the site coverage cell is known and no protected
/// `absence-uncertified` event world survives. Read here independently of the lab.
#[test]
fn durable_reader_agrees_with_every_report() -> TestResult {
    let directory = Directory::new("durable")?;
    for (scenario, ..) in EXPECTED {
        let root = directory.0.join(scenario);
        let output = lab(&["run", scenario], &root)?;
        assert!(output.status.success(), "{scenario}");
        let report = String::from_utf8(output.stdout)?;

        let limits = OrientLimits::default();
        let snapshot = read_deployment(&root, &limits)?;
        assert_eq!(snapshot.events.len(), 1, "{scenario}");
        let orientation = orient_deployment(
            &snapshot,
            &OrientRequest {
                view: AgentView::EpistemicMap,
                principal: PrincipalId::parse("principal:lab-real-crates")?,
                budget_tokens: None,
            },
            &limits,
        )?;
        let frame = &orientation.publication.situation.capsule.frame;
        let coverage = frame
            .knowledge_cells
            .iter()
            .find(|cell| cell.claim_id() == CLAIM_COVERAGE)
            .map(|cell| cell.knowledge_state());
        let uncertified = frame
            .world_envelope
            .adversarial_residuals
            .iter()
            .any(|world| world.protected && world.world_id == "world:events:absence-uncertified");
        let durable = coverage == Some(KnowledgeState::Known) && !uncertified;
        assert_eq!(
            field(&report, "absence_certified")?,
            durable.to_string(),
            "{scenario}"
        );
        if scenario == "quiet" {
            // The retained source coverage record covers both domains, and the rejected event's
            // residual is retracted for that stated, verified reason (fss-tch7u).
            assert_eq!(coverage, Some(KnowledgeState::Known));
            assert!(!uncertified);
            assert!(report.contains(r#""absence":"certified""#));
        } else {
            assert!(!durable, "{scenario}");
        }
    }
    Ok(())
}

#[test]
fn reports_are_byte_identical_across_fresh_roots() -> TestResult {
    let directory = Directory::new("determinism")?;
    for (scenario, ..) in EXPECTED {
        let first = lab(
            &["run", scenario],
            &directory.0.join(format!("{scenario}-a")),
        )?;
        let second = lab(
            &["run", scenario],
            &directory.0.join(format!("{scenario}-b")),
        )?;
        assert!(
            first.status.success() && second.status.success(),
            "{scenario}"
        );
        assert_eq!(first.stdout, second.stdout, "{scenario}");
    }
    Ok(())
}

#[test]
fn a_missing_root_and_an_unknown_scenario_are_refused() -> TestResult {
    let missing = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-lab",
    ))
    .args(["run", "quiet"])
    .output()?;
    assert_eq!(missing.status.code(), Some(2));
    assert!(missing.stdout.is_empty());
    assert!(String::from_utf8(missing.stderr)?.contains("\"schema\":\"fss.cli_diagnostic.v1\""));

    let directory = Directory::new("unknown")?;
    let unknown = lab(&["run", "unknown-scenario"], &directory.0.join("root"))?;
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8(unknown.stderr)?.contains("ERR-CLI-MALFORMED-VALUE-001"));
    Ok(())
}

#[test]
fn non_empty_root_is_refused_without_modifying_existing_files() -> TestResult {
    let directory = Directory::new("non-empty")?;
    let sentinel = directory.0.join("operator-keep.txt");
    std::fs::write(&sentinel, b"do-not-touch")?;

    for args in [&["run", "quiet"][..], &["matrix"][..]] {
        let output = lab(args, &directory.0)?;
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8(output.stderr)?;
        assert!(
            stderr.contains("ERR-LAB-ROOT-NOT-EMPTY-001"),
            "{args:?}: {stderr}"
        );
        assert!(stderr.contains("root_not_empty"), "{args:?}: {stderr}");
    }

    assert_eq!(std::fs::read_dir(&directory.0)?.count(), 1);
    assert_eq!(std::fs::read(&sentinel)?, b"do-not-touch");
    Ok(())
}

#[test]
fn matrix_is_byte_identical_across_fresh_roots_and_covers_all_six_scenarios() -> TestResult {
    let directory = Directory::new("matrix-det")?;
    let first = lab(&["matrix"], &directory.0.join("matrix-a"))?;
    let second = lab(&["matrix"], &directory.0.join("matrix-b"))?;
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(first.stdout, second.stdout);
    let body = String::from_utf8(first.stdout)?;
    assert!(body.starts_with(r#"{"schema":"fss.lab.matrix.v1","reports":["#));
    for (scenario, ..) in EXPECTED {
        assert!(
            body.contains(&format!(r#""scenario":"{scenario}""#)),
            "matrix output missing scenario {scenario}"
        );
    }
    Ok(())
}

/// Forbidden private-stack filenames inside `crates/fss-cli/src/bin/fss-lab` (fss-2h5zq.14).
const FORBIDDEN_LAB_FILES: [&str; 4] = ["digest.rs", "ledger.rs", "spool.rs", "effects.rs"];

/// Forbidden private-stack implementation tokens inside `crates/fss-cli/src/bin/fss-lab`
/// (fss-2h5zq.14 refinement round 1).
const FORBIDDEN_LAB_PATTERNS: [&str; 9] = [
    "0x428a2f98",
    "fn compress",
    "mod digest",
    "mod ledger",
    "mod spool",
    "mod effects",
    "struct EvidenceLedger",
    "struct SourceSpool",
    "struct EffectCoordinator",
];

fn scan_lab_dir_for_private_stack(root: &Path) -> Result<Vec<String>, std::io::Error> {
    fn walk(base: &Path, dir: &Path, findings: &mut Vec<String>) -> Result<(), std::io::Error> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let path = entry.path();
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                walk(base, &path, findings)?;
                continue;
            }
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && FORBIDDEN_LAB_FILES.contains(&name)
            {
                findings.push(format!("forbidden-file:{rel}"));
            }
            if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                let text = std::fs::read_to_string(&path)?;
                for pattern in FORBIDDEN_LAB_PATTERNS {
                    if text.contains(pattern) {
                        findings.push(format!("forbidden-pattern:{rel}:{pattern}"));
                    }
                }
            }
        }
        Ok(())
    }

    let mut findings = Vec::new();
    walk(root, root, &mut findings)?;
    Ok(findings)
}

#[test]
fn fss_lab_contains_no_private_crypto_ledger_spool_or_effects_stack() -> TestResult {
    let lab_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/bin/fss-lab");
    assert!(
        lab_dir.is_dir(),
        "expected fss-lab source directory at {}",
        lab_dir.display()
    );
    let findings = scan_lab_dir_for_private_stack(&lab_dir)?;
    assert!(
        findings.is_empty(),
        "private stack crept back into {}: {findings:?}",
        lab_dir.display()
    );
    Ok(())
}

#[test]
fn private_stack_guard_catches_every_forbidden_file_and_pattern() -> TestResult {
    let clean_dir = Directory::new("guard-clean")?;
    std::fs::write(
        clean_dir.0.join("main.rs"),
        "fn main() { let _ = \"real crates only\"; }\n",
    )?;
    assert!(scan_lab_dir_for_private_stack(&clean_dir.0)?.is_empty());

    for filename in FORBIDDEN_LAB_FILES {
        let dir = Directory::new("guard-file")?;
        std::fs::write(dir.0.join(filename), "// empty\n")?;
        let findings = scan_lab_dir_for_private_stack(&dir.0)?;
        assert_eq!(
            findings,
            vec![format!("forbidden-file:{filename}")],
            "guard failed to catch forbidden file {filename}"
        );
    }

    for pattern in FORBIDDEN_LAB_PATTERNS {
        let dir = Directory::new("guard-pattern")?;
        std::fs::write(
            dir.0.join("planted.rs"),
            format!("// planted test\nlet _ = \"{pattern}\";\n"),
        )?;
        let findings = scan_lab_dir_for_private_stack(&dir.0)?;
        assert_eq!(
            findings,
            vec![format!("forbidden-pattern:planted.rs:{pattern}")],
            "guard failed to catch forbidden pattern {pattern}"
        );
    }

    Ok(())
}

/// Stored per-scenario and matrix stdout SHA-256 baselines from `fss-2h5zq.12`
/// (`cap_lab_real_crates.sh`, `run_0001.log`) used to verify stability in `fss-2h5zq.56`.
const BASELINE_OTHER_SCENARIO_SHA256: [(&str, &str); 5] = [
    (
        "quiet",
        "sha256:64fa6a2e2e5dd0e241f530eb67b600fce6427866ac5ebb26386edb4d6c331ba7",
    ),
    (
        "raccoon",
        "sha256:07e0cb405513ccbf935513e516c34c1a8df5a2be3407d726cb7389939a733743",
    ),
    (
        "intrusion",
        "sha256:f9bb0359614c061e9db4b559fb4b3cd2b72419be3a91bad896e981924145b4ad",
    ),
    (
        "lost-ack",
        "sha256:0b33526f74b7b22b2fb96f5a8a757106fb391d49dfeb1401fd2aae04f6f5baa1",
    ),
    (
        "corrupt-source",
        "sha256:17732f1de0de93f987190681461323ee08ddd26ba9c533650455a42970458eb2",
    ),
];

const BASELINE_SNEAKY_SHA256: &str =
    "sha256:4d690c2f4e1c5e07024264d220e7ad6e83f2257ad22fbe22aa70bec1840c62ba";

const BASELINE_MATRIX_SHA256: &str =
    "sha256:3ad84fceedd12f5bbfc88ea16bf4574ad93cce299092f689d0f2bd3afe3beac8";

#[test]
fn sneaky_geometric_coverage_and_probe_affordance_match_physical_scene() -> TestResult {
    let directory = Directory::new("sneaky-geometry")?;
    let root = directory.0.join("sneaky");
    let output = lab(&["run", "sneaky"], &root)?;
    assert!(
        output.status.success(),
        "sneaky failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let digest = ContentDigest::sha256(&output.stdout).to_text();
    assert_eq!(digest, BASELINE_SNEAKY_SHA256);

    let report = String::from_utf8(output.stdout)?;
    assert_eq!(field(&report, "schema")?, "fss.lab.scenario.v2");
    assert_eq!(field(&report, "scenario")?, "sneaky");
    assert_eq!(field(&report, "envelope")?, "protected_residual");
    assert_eq!(field(&report, "absence_certified")?, "false");
    assert!(report.contains(r#""absence":{"not_certifiable":"coverage_gap"}"#));
    assert!(report.contains(r#""corroboration":"single_source""#));
    assert!(report.contains(r#""geometric_coverage":{"basis_digest":"sha256:"#));
    assert!(report.contains(r#""mesh_digest":"sha256:"#));
    assert!(report.contains(r#""source_scene_digest":"sha256:"#));
    assert!(report.contains(r#""zone":"zone:front-walk","tick":2,"state":"observed""#));
    assert!(report.contains(r#""zone":"zone:side-passage","tick":3,"state":"not_observable""#));
    assert!(report.contains(r#""camera":"cam-front","state":"outside_frustum","samples":64,"visible":0,"outside_frustum":64,"occluded":0"#));
    assert!(report.contains(r#""camera":"cam-side","state":"occluded","samples":64,"visible":0,"outside_frustum":0,"occluded":64"#));
    assert!(report.contains(r#""class":"probe","operation":"investigate.probe_uncovered_zone""#));
    assert!(report.contains(r#""zone":"zone:side-passage""#));
    assert!(report.contains("cam-front outside_frustum"));
    assert!(report.contains("cam-side occluded"));

    // Verify the retained coverage witness on disk matches the geometric visibility assessment.
    let witness_section = report
        .split_once(r#""coverage_witness":"#)
        .ok_or("missing coverage_witness")?
        .1;
    let witness_digest = ContentDigest::parse(field(witness_section, "digest")?)?;
    let deployment = reopen(&root)?;
    let witness = fss_core::CoverageWitness::from_canonical_bytes(
        &deployment.publisher().spool().read(witness_digest)?,
    )?;
    assert_eq!(
        witness.authorized_domain,
        std::collections::BTreeSet::from([
            "zone:front-walk".to_owned(),
            "zone:side-passage".to_owned(),
        ])
    );
    assert_eq!(
        witness.observed_domain,
        std::collections::BTreeSet::from(["zone:front-walk".to_owned()])
    );
    assert_eq!(witness.completeness, fss_core::Completeness::Partial);
    assert_eq!(witness.continuity, fss_core::CoverageContinuity::Gapped);
    assert!(!witness.certifies_absence());
    Ok(())
}

#[test]
fn other_five_scenarios_and_matrix_match_stored_baseline_sha256() -> TestResult {
    let directory = Directory::new("geo-stability")?;
    for (scenario, expected_sha) in BASELINE_OTHER_SCENARIO_SHA256 {
        let root = directory.0.join(scenario);
        let output = lab(&["run", scenario], &root)?;
        assert!(
            output.status.success(),
            "{scenario} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let digest = ContentDigest::sha256(&output.stdout).to_text();
        assert_eq!(
            digest, expected_sha,
            "{scenario} stdout drifted from baseline"
        );
        let text = String::from_utf8(output.stdout)?;
        assert!(
            !text.contains(r#""geometric_coverage""#),
            "{scenario} should not carry sneaky geometric_coverage"
        );
    }

    let matrix = lab(&["matrix"], &directory.0.join("matrix"))?;
    assert!(
        matrix.status.success(),
        "matrix failed: {}",
        String::from_utf8_lossy(&matrix.stderr)
    );
    assert_eq!(
        ContentDigest::sha256(&matrix.stdout).to_text(),
        BASELINE_MATRIX_SHA256
    );
    Ok(())
}
