#![forbid(unsafe_code)]

use super::*;
use crate::error::CliError;
use crate::token::ArgToken;

fn parse(options: &[&str]) -> std::result::Result<ExportEvidenceCommand, CliError> {
    let tokens = std::iter::once("export-evidence")
        .chain(options.iter().copied())
        .enumerate()
        .map(|(i, s)| ArgToken::new(i, s.to_string()))
        .collect::<Vec<_>>();
    parse_export_evidence_args(&tokens)
}

const ROOT: &str = "sha256:abf53ffec8882a83bdc4f0fe43d92f43c16878f13b9fceea2ea77adabb72bc19";
const TRUST: &[&str] = &[
    "--export-root",
    ROOT,
    "--recipient",
    "recipient:one",
    "--attested-now-ns",
    "111:112",
];

#[test]
fn closed_modes_reject_incomplete_or_mixed_claims() {
    let verify = ["--verify", "report"];
    for extra in [
        &["--input", "event.fssp"][..],
        &["--out", "site"],
        &["--approve", ROOT],
        &["--principal", "principal:two"],
        &["--root", "private"],
        &["--verify", "private"],
        &["--recipient", "recipient:one"],
        &["--whole-source", "no"],
        &["--json", "--json"],
    ] {
        assert!(
            parse(&[&verify, TRUST, extra].concat()).is_err(),
            "{extra:?}"
        );
    }
    for key in 0..3 {
        let mut options = [verify.as_slice(), TRUST].concat();
        let at = 2 + key * 2;
        options.drain(at..at + 2);
        assert!(parse(&options).is_err());
    }
    let legacy = parse(&["--verify", "report"]);
    assert!(matches!(legacy, Ok(ExportEvidenceCommand::Verify(_))));
    assert!(matches!(
        parse(&[verify.as_slice(), TRUST].concat()),
        Ok(ExportEvidenceCommand::Report(_))
    ));
}

#[test]
fn legacy_signing_option_is_refused_without_echo() {
    for options in [
        vec!["--signing-seed-hex", "discard-private-value"],
        vec!["--signing-seed-hex=discard-private-value"],
    ] {
        let err = parse(&options);
        assert!(err.is_err());
        assert!(!format!("{err:?}").contains("discard-private-value"));
    }
}

#[test]
fn request_cancelled_before_first_read_has_no_approval_or_output()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    let control = RequestControl::new(&|| true);
    for mode in [
        &["--input", "absent", "--out", "unused"][..],
        &["--verify", "absent"],
    ] {
        let cmd = parse(&[mode, TRUST].concat()).map_err(|err| format!("{err:?}"))?;
        let (doc, exit) = execute_export_evidence_with_control(&cmd, &control);
        assert_eq!(exit, ExitIdentity::AGENT_REFUSED);
        assert!(doc.contains(crate::error::ERR_CLI_READ_CANCELLED));
        assert!(!doc.contains("approvalDigest"));
    }
    Ok(())
}
