#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Deterministic reference surveillance laboratory CLI.
//!
//! Laboratory scenarios drive the real pure-Rust stack through [`ReferenceDeployment`](fss_reference::ReferenceDeployment)
//! under a caller-given `--root` directory.

mod crash_matrix;
mod decode;
mod replay_rtsp;
mod file_activity;
mod recover;
mod scenario;
mod scene;
mod sim_provider;

use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

#[cfg(test)]
use fss_cli::{ArgToken, parse_lab_tokens};
use fss_cli::{
    LabAction, RecoverRequest, emit_diagnostic, lab_help_text, lab_recover_diagnostic,
    parse_lab_args,
};
use scenario::{ScenarioKind, run_scenario};

const ALL_SCENARIOS: [ScenarioKind; 6] = [
    ScenarioKind::Quiet,
    ScenarioKind::Raccoon,
    ScenarioKind::Intrusion,
    ScenarioKind::Sneaky,
    ScenarioKind::LostAcknowledgement,
    ScenarioKind::CorruptSource,
];

pub(crate) fn main() -> ExitCode {
    match parse_lab_args(env::args_os().skip(1)) {
        Ok(LabAction::Recover {
            root,
            request,
            json,
        }) => recover_command(&root, &request, json),
        Ok(action) => match run_action(action) {
            Ok(output) => {
                println!("{output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("fss-lab: {error}");
                ExitCode::from(1)
            }
        },
        Err(error) => {
            emit_diagnostic(&error, "fss-lab", None);
            ExitCode::from(error.exit_identity().code)
        }
    }
}

fn run_action(action: LabAction) -> Result<String, String> {
    match action {
        LabAction::Help => Ok(lab_help_text().to_owned()),
        LabAction::List => Ok(render_scenario_list()),
        LabAction::Matrix { root } => {
            check_root_empty(&root)?;
            render_matrix(&root)
        }
        LabAction::SelfTest { root } => {
            check_root_empty(&root)?;
            self_test(&root)
        }
        LabAction::Run { scenario, root } => {
            check_root_empty(&root)?;
            let scenario = ScenarioKind::parse(&scenario).map_err(|error| error.to_string())?;
            run_scenario(scenario, &root)
                .map(|report| report.render_json())
                .map_err(|error| error.to_string())
        }
        LabAction::Replay {
            scenario,
            repeat,
            root,
        } => {
            check_root_empty(&root)?;
            replay(&scenario, repeat, &root)
        }
        LabAction::CrashMatrix {
            root,
            scenario,
            json,
        } => {
            check_root_empty(&root)?;
            crash_matrix_command(&scenario, json, &root)
        }
        LabAction::ReplayRtsp { input } => replay_rtsp::run(&input),
        LabAction::ReplayRtspEpochs { inputs } => replay_rtsp::run_epochs(&inputs),
        LabAction::Decode {
            input,
            root,
            interpretation,
            json,
        } => {
            check_root_empty(&root)?;
            let report = decode::run(&input, &root, interpretation)?;
            Ok(if json {
                report.render_json()
            } else {
                report.render_text()
            })
        }
        LabAction::Recover {
            root,
            request,
            json,
        } => {
            let report = recover::run(&root, &request);
            let rendered = render_recover(&report, json);
            match report.outcome() {
                recover::RecoverOutcome::Refused(refusal) => Err(format!(
                    "{}: {}: {rendered}",
                    refusal.error_id(),
                    refusal.code()
                )),
                recover::RecoverOutcome::Failed(reason) => Err(format!("recover failed: {reason}")),
                recover::RecoverOutcome::Indeterminate(reason) => Err(format!(
                    "recover indeterminate: {reason}; reopen to reconcile: {rendered}"
                )),
                _ => Ok(rendered),
            }
        }
    }
}

fn render_recover(report: &recover::RecoverReport, json: bool) -> String {
    if json {
        report.render_json()
    } else {
        report.render_text()
    }
}

/// `fss-lab recover`: the report always goes to stdout. A typed refusal exits 6
/// (`EXIT-LAB-RECOVER-REFUSED-006`) with an `fss.cli_diagnostic.v1` line naming the
/// `ERR-LAB-RECOVER-*` identity on stderr; a failure without a registered refusal, or an
/// indeterminate outcome (the store is poisoned and must be reopened), exits 1.
fn recover_command(root: &Path, request: &RecoverRequest, json: bool) -> ExitCode {
    let report = recover::run(root, request);
    println!("{}", render_recover(&report, json));
    match report.outcome() {
        recover::RecoverOutcome::Refused(refusal) => {
            eprintln!(
                "fss-lab: error[{}]: {}: recover refused on {}",
                refusal.error_id(),
                refusal.code(),
                root.display()
            );
            eprintln!("{}", lab_recover_diagnostic(refusal.error_id(), root));
            ExitCode::from(fss_cli::ExitIdentity::LAB_RECOVER_REFUSED.code)
        }
        recover::RecoverOutcome::Failed(reason) => {
            eprintln!("fss-lab: recover failed: {reason}");
            ExitCode::from(1)
        }
        recover::RecoverOutcome::Indeterminate(reason) => {
            eprintln!(
                "fss-lab: recover indeterminate: {reason}; the store is poisoned, reopen to reconcile"
            );
            ExitCode::from(1)
        }
        _ => ExitCode::SUCCESS,
    }
}

/// Runs the crash matrix. A failing verdict is still reported in full on stdout, and the command
/// then exits non-zero.
fn crash_matrix_command(scenario: &str, json: bool, root: &Path) -> Result<String, String> {
    if scenario != crash_matrix::MATRIX_SCENARIO.as_str() {
        return Err(format!(
            "crash-matrix has an expected-class table only for {}",
            crash_matrix::MATRIX_SCENARIO.as_str()
        ));
    }
    let rows = crash_matrix::run_matrix(root)?;
    let rendered = if json {
        crash_matrix::render_json(&rows)
    } else {
        crash_matrix::render_text(&rows)
    };
    if crash_matrix::verdict(&rows) {
        Ok(rendered)
    } else {
        println!("{rendered}");
        Err(format!(
            "crash matrix verdict fail: {} of {} rows differ from the documented recovery contract",
            rows.iter().filter(|row| !row.passes()).count(),
            rows.len()
        ))
    }
}

fn check_root_empty(root: &Path) -> Result<(), String> {
    if root.exists() {
        if !root.is_dir() {
            return Err(format!(
                "ERR-LAB-ROOT-NOT-EMPTY-001: root_not_empty: target root is not a directory: {}",
                root.display()
            ));
        }
        let mut read_dir =
            fs::read_dir(root).map_err(|err| format!("io error reading root: {err}"))?;
        if let Some(entry) = read_dir.next() {
            let _ = entry.map_err(|err| format!("io error reading root entry: {err}"))?;
            return Err(format!(
                "ERR-LAB-ROOT-NOT-EMPTY-001: root_not_empty: target root directory is not empty: {}",
                root.display()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
fn run(arguments: Vec<String>) -> Result<String, String> {
    let tokens: Vec<ArgToken> = arguments
        .into_iter()
        .enumerate()
        .map(|(index, raw)| ArgToken::new(index, raw))
        .collect();
    let action = parse_lab_tokens(&tokens).map_err(|error| error.to_string())?;
    run_action(action)
}

fn render_scenario_list() -> String {
    let mut output = String::from("{\"schema\":\"fss.lab.scenarios.v1\",\"scenarios\":[");
    for (index, scenario) in ALL_SCENARIOS.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        output.push('"');
        output.push_str(scenario.as_str());
        output.push('"');
    }
    output.push_str("]}");
    output
}

fn render_matrix(root: &Path) -> Result<String, String> {
    let mut output = String::from("{\"schema\":\"fss.lab.matrix.v1\",\"reports\":[");
    for (index, scenario) in ALL_SCENARIOS.iter().copied().enumerate() {
        if index > 0 {
            output.push(',');
        }
        let scenario_root = root.join(scenario.as_str());
        output.push_str(
            &run_scenario(scenario, &scenario_root)
                .map_err(|error| error.to_string())?
                .render_json(),
        );
    }
    output.push_str("]}");
    Ok(output)
}

fn replay(scenario: &str, repeat: usize, root: &Path) -> Result<String, String> {
    if repeat < 2 {
        return Err("replay requires --repeat >= 2".to_owned());
    }
    if repeat > 10_000 {
        return Err("replay repeat count exceeds the 10000-run bound".to_owned());
    }
    let scenario = ScenarioKind::parse(scenario).map_err(|error| error.to_string())?;
    let run_0_root = root.join("run-0");
    let expected = run_scenario(scenario, &run_0_root)
        .map_err(|error| error.to_string())?
        .render_json();
    for iteration in 1..repeat {
        let run_i_root = root.join(format!("run-{iteration}"));
        let observed = run_scenario(scenario, &run_i_root)
            .map_err(|error| error.to_string())?
            .render_json();
        if observed != expected {
            return Err(format!(
                "deterministic replay diverged at iteration {}",
                iteration + 1
            ));
        }
    }
    let mut encoder = fss_core::CanonicalEncoder::new();
    encoder.text("fss.lab.replay.transcript.v1");
    encoder.bytes(expected.as_bytes());
    let digest = fss_core::ContentDigest::sha256(&encoder.finish()).to_string();

    Ok(format!(
        "{{\"schema\":\"fss.lab.replay.v1\",\"scenario\":\"{}\",\"runs\":{},\"deterministic\":true,\"transcript_digest\":\"{}\",\"report\":{}}}",
        scenario.as_str(),
        repeat,
        digest,
        expected
    ))
}

fn self_test(root: &Path) -> Result<String, String> {
    let first = render_matrix(&root.join("test-1"))?;
    let second = render_matrix(&root.join("test-2"))?;
    if first != second {
        return Err("scenario matrix is not deterministic".to_owned());
    }
    let mut encoder = fss_core::CanonicalEncoder::new();
    encoder.text("fss.lab.self_test.matrix.v1");
    encoder.bytes(first.as_bytes());
    let digest = fss_core::ContentDigest::sha256(&encoder.finish()).to_string();

    Ok(format!(
        "{{\"schema\":\"fss.lab.self_test.v1\",\"status\":\"pass\",\"scenario_count\":{},\"matrix_digest\":\"{}\"}}",
        ALL_SCENARIOS.len(),
        digest
    ))
}

#[cfg(test)]
mod tests {
    use super::{render_matrix, replay, run, self_test};

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fss-lab-main-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn public_commands_are_deterministic() {
        let root_mat = temp_root("mat");
        let first = render_matrix(&root_mat.join("m1"));
        let second = render_matrix(&root_mat.join("m2"));
        assert!(first.is_ok());
        assert!(second.is_ok());
        if let (Ok(f), Ok(s)) = (first, second) {
            assert_eq!(f, s);
        }
        let root_st = temp_root("st");
        let st = self_test(&root_st);
        assert!(st.is_ok());
        if let Ok(text) = st {
            assert!(text.contains("\"status\":\"pass\""));
        }
        let root_rep = temp_root("rep");
        let rep = replay("intrusion", 3, &root_rep);
        assert!(rep.is_ok());
        if let Ok(text) = rep {
            assert!(text.contains("\"deterministic\":true"));
        }
        let _ = std::fs::remove_dir_all(&root_mat);
        let _ = std::fs::remove_dir_all(&root_st);
        let _ = std::fs::remove_dir_all(&root_rep);
    }

    /// SHA-256 and length of the exact `fss-lab matrix` stdout line (without the trailing
    /// newline) produced by origin/main d958255, before the executor-backed observation
    /// variant existed (fss-2h5zq.51; the `lab_matrix_baseline_sha256` of fss-2h5zq.12).
    /// Re-measured unchanged on origin/main e4c68b7 before fss-2h5zq.55.
    const MAIN_MATRIX_SHA256: &str =
        "sha256:aa5923d94cc427c524c0d2172cbf53a91fb8c4c81f77c073949284e463c8ac0e";
    const MAIN_MATRIX_BYTES: usize = 8621;

    /// The exact `sneaky` report inside that main matrix (scripted `cam-side` drop at tick 2),
    /// recorded from origin/main e4c68b7. Since fss-2h5zq.55 sneaky derives its gap from the
    /// scene geometry, so only its bytes change; splicing this report back in place of the new
    /// one must reproduce the main matrix byte for byte, which proves the other five reports
    /// (and the matrix framing) are unchanged.
    const MAIN_SNEAKY_REPORT: &str = concat!(
        r#"{"schema":"fss.lab.scenario.v2","scenario":"sneaky","ledger_sequence":2"#,
        r#","anchor_sequence":2"#,
        r#","ledger_anchor_root":"sha256:14fdc97ae2228310d89ef43c5cf01c721fd50a65da3ec115d00c8a1356727dc3""#,
        r#","anchor_root":"sha256:14fdc97ae2228310d89ef43c5cf01c721fd50a65da3ec115d00c8a1356727dc3""#,
        r#","publication_root":"sha256:45dde405cf9c585aea03959707ce067b1db4813dc756c53203b6bea0a91d2fdd""#,
        r#","source_root":"sha256:45dde405cf9c585aea03959707ce067b1db4813dc756c53203b6bea0a91d2fdd""#,
        r#","envelope":"protected_residual","event_disposition":"protected_residual""#,
        r#","absence_certified":false,"transient_indeterminate":false,"effect_state":null"#,
        r#","obligation_state":null"#,
        r#","knowledge":{"absence":{"not_certifiable":"coverage_gap"}"#,
        r#","corroboration":"single_source","coverage_gaps":["cam-side:2"]}"#,
        r#","affordances":[{"class":"probe""#,
        r#","operation":"investigate.hydrate_adjacent_sensor""#,
        r#","reason":"a material person hypothesis remains without independent corroboration"}"#,
        r#",{"class":"observe","operation":"session.follow""#,
        r#","reason":"wait for a discriminating observation while preserving the residual"}]"#,
        r#","warnings":["coverage_gap:cam-side:2"]"#,
        r#","situation_digest":"sha256:567a96d7216918cf09691693c4c3f0117e9c969332f639a0ee76ccc49075e00e""#,
        r#","handoff_digest":"sha256:b6a5c5e9693d158ae7215ab158019db50917a54743d6fa36f966d01c4e6da3b7""#,
        r#","crate_generations":{"fss-cli":"0.0.1","fss-core":"0.0.1""#,
        r#","fss-geometry":"0.0.1","fss-ledger":"0.0.1","fss-model-ir":"0.0.1""#,
        r#","fss-object":"0.0.1","fss-packet":"0.0.1","fss-publication":"0.0.1""#,
        r#","fss-reference":"0.0.1","fss-tensor":"0.0.1","fss-twin":"0.0.1"}}"#,
    );
    const MAIN_SNEAKY_REPORT_SHA256: &str =
        "sha256:37a3ee18ff78d17d4d89262289399aafc665d98a85376528854c0ec448ca9f75";

    /// The exact `quiet` report inside that main matrix, recorded from origin/main 6d4513b
    /// before review r12 of fss-2h5zq.11. The lab asserted its certification while the real
    /// situation refused it: the coverage witness was anchored before the event publication and
    /// the slot commit moved the anchor, so `compile_reference_situation` kept the
    /// `absence-uncertified` residual world.
    ///
    /// Review r13 rejected the r12 repair (a lab-minted copy of the witness re-anchored to the
    /// final anchor). Since fss-tch7u the stored witness is derived by the source coverage
    /// producer and retained in a committed `coverage_witness` record (one more commit, and the
    /// record in the slot), and both readers certify it under the stored-witness rule. So the
    /// label is main's again, honestly earned; what changes is the ledger position and roots,
    /// the situation and handoff (which now name the retained record), and the affordance reason,
    /// which no longer claims more than the No-Claim allows.
    const MAIN_QUIET_REPORT: &str = concat!(
        r#"{"schema":"fss.lab.scenario.v2","scenario":"quiet","ledger_sequence":2"#,
        r#","anchor_sequence":2"#,
        r#","ledger_anchor_root":"sha256:8d90f17cdfd93b708bf776055a4afb4eaf1aa53a6098ea117fe8148b490e660e""#,
        r#","anchor_root":"sha256:8d90f17cdfd93b708bf776055a4afb4eaf1aa53a6098ea117fe8148b490e660e""#,
        r#","publication_root":"sha256:a8c1343e01a56abdd91d587fdc5a8f9755496c62928dc1b29888c0dd7478e5bb""#,
        r#","source_root":"sha256:a8c1343e01a56abdd91d587fdc5a8f9755496c62928dc1b29888c0dd7478e5bb""#,
        r#","envelope":"certified_quiet","event_disposition":"quiet""#,
        r#","absence_certified":true,"transient_indeterminate":false,"effect_state":null"#,
        r#","obligation_state":null"#,
        r#","knowledge":{"absence":"certified","corroboration":"not_applicable","coverage_gaps":[]}"#,
        r#","affordances":[{"class":"observe","operation":"session.follow""#,
        r#","reason":"continuous authorized coverage certifies no unknown person"}]"#,
        r#","warnings":[]"#,
        r#","situation_digest":"sha256:6528b0cd924f2cff013ea6a2dc4630e71ecfbc6ceac1524ef967660f5773e2f2""#,
        r#","handoff_digest":"sha256:c962ba470af5c364b8a67918f20c1d3da1cbf5a2c26d3c54f40c33a1a80e245a""#,
        r#","crate_generations":{"fss-cli":"0.0.1","fss-core":"0.0.1""#,
        r#","fss-geometry":"0.0.1","fss-ledger":"0.0.1","fss-model-ir":"0.0.1""#,
        r#","fss-object":"0.0.1","fss-packet":"0.0.1","fss-publication":"0.0.1""#,
        r#","fss-reference":"0.0.1","fss-tensor":"0.0.1","fss-twin":"0.0.1"}}"#,
    );
    const MAIN_QUIET_REPORT_SHA256: &str =
        "sha256:0ea57fbc46768ac900a6dd961628a2a3e9034e93db4a58e9777195201bfdaee7";
    /// Quiet's report as main recorded it, and what retaining its witness changes (fss-tch7u).
    /// The label (`certified_quiet`, `quiet`, `absence_certified`, `"absence":"certified"`) is
    /// main's, unchanged.
    const QUIET_LABEL_REPLACEMENTS: [(&str, &str); 8] = [
        (r#""ledger_sequence":2"#, r#""ledger_sequence":3"#),
        (r#""anchor_sequence":2"#, r#""anchor_sequence":3"#),
        (
            r#""ledger_anchor_root":"sha256:8d90f17cdfd93b708bf776055a4afb4eaf1aa53a6098ea117fe8148b490e660e""#,
            r#""ledger_anchor_root":"sha256:bfde780282050d7d1b422dc7f073067064b3c2b88cd05f258295250eb414580c""#,
        ),
        (
            r#""anchor_root":"sha256:8d90f17cdfd93b708bf776055a4afb4eaf1aa53a6098ea117fe8148b490e660e""#,
            r#""anchor_root":"sha256:bfde780282050d7d1b422dc7f073067064b3c2b88cd05f258295250eb414580c""#,
        ),
        (
            r#"_root":"sha256:a8c1343e01a56abdd91d587fdc5a8f9755496c62928dc1b29888c0dd7478e5bb","source_root":"sha256:a8c1343e01a56abdd91d587fdc5a8f9755496c62928dc1b29888c0dd7478e5bb""#,
            r#"_root":"sha256:33b100df60a33aca07671a644f2532a189f1ca852953e4cccf6c1e73b2cd29ed","source_root":"sha256:33b100df60a33aca07671a644f2532a189f1ca852953e4cccf6c1e73b2cd29ed""#,
        ),
        (
            r#""reason":"continuous authorized coverage certifies no unknown person""#,
            r#""reason":"retained continuous authorized coverage observed no unknown person during the interval""#,
        ),
        (
            r#""situation_digest":"sha256:6528b0cd924f2cff013ea6a2dc4630e71ecfbc6ceac1524ef967660f5773e2f2""#,
            r#""situation_digest":"sha256:987067d3c2e316187fea110eb0321107190d6813e5ac8edc30d2275aa68ecf80""#,
        ),
        (
            r#""handoff_digest":"sha256:c962ba470af5c364b8a67918f20c1d3da1cbf5a2c26d3c54f40c33a1a80e245a""#,
            r#""handoff_digest":"sha256:90bb5469e92ec595e50cf2d2d2640c3042ca2a3d3e06525ff3585bff9db0a8e3""#,
        ),
    ];
    /// What analysing quiet's frames changes on top of the fss-tch7u report (fss-f8jls). The
    /// label, the ledger position (3) and the affordance are unchanged. The event is now the
    /// policy's rejection over ten retained analysed-nothing results, so its revision bytes (and
    /// with them the ledger anchor root) change; the slot commit also holds those ten results (the
    /// publication root); and the situation and handoff name the analysing generation in the
    /// absence statement and the results as event proof roots.
    const QUIET_ANALYSIS_REPLACEMENTS: [(&str, &str); 5] = [
        (
            r#""ledger_anchor_root":"sha256:bfde780282050d7d1b422dc7f073067064b3c2b88cd05f258295250eb414580c""#,
            r#""ledger_anchor_root":"sha256:050a33351e364fc72d63d7bc13c41091459652300582a8157a9aac195c4b3fe4""#,
        ),
        (
            r#""anchor_root":"sha256:bfde780282050d7d1b422dc7f073067064b3c2b88cd05f258295250eb414580c""#,
            r#""anchor_root":"sha256:050a33351e364fc72d63d7bc13c41091459652300582a8157a9aac195c4b3fe4""#,
        ),
        (
            r#"_root":"sha256:33b100df60a33aca07671a644f2532a189f1ca852953e4cccf6c1e73b2cd29ed","source_root":"sha256:33b100df60a33aca07671a644f2532a189f1ca852953e4cccf6c1e73b2cd29ed""#,
            r#"_root":"sha256:660b059aaa3890f1fd42871e5811c165fb17ff2e44fb9911e5a02895322f664d","source_root":"sha256:660b059aaa3890f1fd42871e5811c165fb17ff2e44fb9911e5a02895322f664d""#,
        ),
        (
            r#""situation_digest":"sha256:987067d3c2e316187fea110eb0321107190d6813e5ac8edc30d2275aa68ecf80""#,
            r#""situation_digest":"sha256:8e4ffd749497d893b1c9ce539a89878bcd111c1fc01c3cc77b6a36676230e66c""#,
        ),
        (
            r#""handoff_digest":"sha256:90bb5469e92ec595e50cf2d2d2640c3042ca2a3d3e06525ff3585bff9db0a8e3""#,
            r#""handoff_digest":"sha256:6e08c20007535ebea386e58e928e430ec54a0f8e9e2f8a0ece8640e557ec202b""#,
        ),
    ];
    /// What citing the analyses in the absence cell changes on top of that (fss-f8jls review D4).
    /// The event, the ledger and the publication are unchanged (the rule's re-run of the policy
    /// and the gapped-record guard change no byte of a certifying run); the situation's absence
    /// cell now also cites the ten analysis results, so the situation digest changes, and the
    /// handoff that seals the situation changes with it.
    const QUIET_CELL_ANALYSIS_REPLACEMENTS: [(&str, &str); 2] = [
        (
            r#""situation_digest":"sha256:8e4ffd749497d893b1c9ce539a89878bcd111c1fc01c3cc77b6a36676230e66c""#,
            r#""situation_digest":"sha256:f4c90798da794e96a4abc2c7e34feaaa60bca89b775dcd9949f6b1952a6d60b6""#,
        ),
        (
            r#""handoff_digest":"sha256:6e08c20007535ebea386e58e928e430ec54a0f8e9e2f8a0ece8640e557ec202b""#,
            r#""handoff_digest":"sha256:dc35e8ab5caa58c80b3b191b0c4349e933c70fc5ef933c313598ae54c505d63d""#,
        ),
    ];

    #[test]
    fn four_mock_scenarios_are_byte_identical_to_main_and_only_quiet_and_sneaky_change() {
        assert_eq!(
            fss_core::ContentDigest::sha256(MAIN_SNEAKY_REPORT.as_bytes()).to_string(),
            MAIN_SNEAKY_REPORT_SHA256
        );
        assert_eq!(
            fss_core::ContentDigest::sha256(MAIN_QUIET_REPORT.as_bytes()).to_string(),
            MAIN_QUIET_REPORT_SHA256
        );
        let root = temp_root("mat-baseline");
        let matrix = render_matrix(&root);
        let _ = std::fs::remove_dir_all(&root);
        let matrix = matrix.unwrap_or_default();

        // Quiet differs from main exactly by its retained coverage record (fss-tch7u) and the
        // analysis of its frames (fss-f8jls); its label is main's.
        let quiet_start = matrix
            .find("{\"schema\":\"fss.lab.scenario.v2\",\"scenario\":\"quiet\"")
            .unwrap_or(matrix.len());
        let quiet_end = matrix
            .find(",{\"schema\":\"fss.lab.scenario.v2\",\"scenario\":\"raccoon\"")
            .unwrap_or(matrix.len());
        assert!(
            quiet_start < quiet_end,
            "quiet report not found in the matrix"
        );
        let quiet = &matrix[quiet_start..quiet_end];
        let mut expected = MAIN_QUIET_REPORT.to_owned();
        for (main, now) in QUIET_LABEL_REPLACEMENTS
            .into_iter()
            .chain(QUIET_ANALYSIS_REPLACEMENTS)
            .chain(QUIET_CELL_ANALYSIS_REPLACEMENTS)
        {
            assert_eq!(expected.matches(main).count(), 1, "{main}");
            expected = expected.replace(main, now);
        }
        assert_eq!(quiet, expected);
        let matrix = format!(
            "{}{MAIN_QUIET_REPORT}{}",
            &matrix[..quiet_start],
            &matrix[quiet_end..]
        );

        let start = matrix
            .find("{\"schema\":\"fss.lab.scenario.v2\",\"scenario\":\"sneaky\"")
            .unwrap_or(matrix.len());
        let end = matrix
            .find(",{\"schema\":\"fss.lab.scenario.v2\",\"scenario\":\"lost-ack\"")
            .unwrap_or(matrix.len());
        assert!(start < end, "sneaky report not found in the matrix");
        let sneaky = &matrix[start..end];
        assert!(sneaky.contains("\"geometric_coverage\":{\"basis_digest\":"));
        assert_ne!(sneaky, MAIN_SNEAKY_REPORT);
        let spliced = format!("{}{MAIN_SNEAKY_REPORT}{}", &matrix[..start], &matrix[end..]);
        assert_eq!(spliced.len(), MAIN_MATRIX_BYTES);
        assert_eq!(
            fss_core::ContentDigest::sha256(spliced.as_bytes()).to_string(),
            MAIN_MATRIX_SHA256
        );
        assert_eq!(matrix.matches("geometric_coverage").count(), 1);
        assert!(!matrix.contains("file-activity"));
        assert!(!matrix.contains("\"executor\""));
    }

    #[test]
    fn file_activity_runs_and_replays_but_stays_out_of_the_matrix() {
        let root = temp_root("file-activity-run");
        let run_output = run(vec![
            "run".to_owned(),
            "file-activity".to_owned(),
            "--root".to_owned(),
            root.display().to_string(),
        ]);
        let _ = std::fs::remove_dir_all(&root);
        let report = run_output.unwrap_or_default();
        assert!(report.contains("\"scenario\":\"file-activity\""));
        assert!(report.contains("\"corroboration\":\"single_source\""));
        assert!(!report.contains("\"corroboration\":\"corroborated\""));
        assert!(report.contains("\"not_certifiable\":\"continuity_not_observable\""));
        let root = temp_root("file-activity-replay");
        let replayed = replay("file-activity", 2, &root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            replayed
                .unwrap_or_default()
                .contains("\"deterministic\":true")
        );
        let list = run(vec!["list".to_owned()]).unwrap_or_default();
        assert!(!list.contains("file-activity"));
    }

    #[test]
    fn replay_bounds_are_enforced() {
        let root = temp_root("rep-bounds");
        assert!(replay("quiet", 1, &root).is_err());
        assert!(replay("quiet", 10_001, &root).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_cli_is_rejected() {
        assert!(
            run(vec![
                "run".to_owned(),
                "unknown".to_owned(),
                "--root".to_owned(),
                "/tmp/fss-lab-dummy".to_owned()
            ])
            .is_err()
        );
        assert!(
            run(vec![
                "replay".to_owned(),
                "quiet".to_owned(),
                "--root".to_owned(),
                "/tmp/fss-lab-dummy".to_owned(),
                "--repeat".to_owned(),
                "x".to_owned()
            ])
            .is_err()
        );
    }
}
