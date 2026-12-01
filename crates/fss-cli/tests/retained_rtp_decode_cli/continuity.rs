#![forbid(unsafe_code)]

use super::rtpdump_support::{dump_planned, packetize};
use super::{TestResult, command, directory, field, import_bytes, success, text};

#[test]
fn continuity_measures_cold_source_loss_and_preserves_totals_across_pages() -> TestResult {
    let base = directory("continuity-pages")?;
    let mut packets = packetize(5, 300, 65_534, 7, 90_000, 0);
    packets.remove(46);
    let (root, imported) = import_bytes(&base, &dump_planned(&packets))?;
    let page = |offset: &str| {
        command("continuity", &root, &imported)
            .args(["--window-packets", "2", "--window-offset", offset])
            .output()
    };
    let first = success(page("0")?)?;
    assert_eq!(field(&first, "source_root")?, imported);
    assert_eq!(field(&first, "window_missing_positions")?, "1");
    assert!(field(&first, "degraded_windows")?.parse::<usize>()? >= 1);
    assert_eq!(field(&first, "next_window_offset")?, "32");
    assert!(first.contains("first_picture=verified"));
    assert!(first.contains("outcome=degraded"));
    assert!(first.contains("packet_loss"));
    assert_eq!(
        first.lines().filter(|l| l.starts_with("window=")).count(),
        32
    );
    assert!(!first.contains("window=32 "));
    let without_generations = success(
        command("continuity", &root, &imported)
            .args(["--window-packets", "2", "--generation-offset", "1"])
            .output()?,
    )?;
    assert_eq!(field(&without_generations, "generations")?, "1");
    assert!(
        !without_generations
            .lines()
            .any(|line| line.starts_with("generation="))
    );
    assert!(without_generations.contains("window=0 "));
    assert_eq!(
        field(&without_generations, "window_missing_positions")?,
        "1"
    );
    let second = success(page("32")?)?;
    assert!(second.contains("window=32 "));
    assert!(!second.contains("window=31 "));
    for key in [
        "windows",
        "verified_windows",
        "degraded_windows",
        "window_missing_positions",
    ] {
        assert_eq!(field(&first, key)?, field(&second, key)?);
    }
    for report in [&first, &second] {
        assert_eq!(field(report, "absence_certifiable")?, "false");
        assert_eq!(field(report, "live_coverage")?, "false");
        assert_eq!(field(report, "capture_time_class")?, "unknown");
        assert!(!report.contains("luma_sha256"));
    }
    Ok(())
}

#[test]
fn continuity_preserves_a_bad_tail_and_refuses_insufficient_custody_budget() -> TestResult {
    let base = directory("continuity-tail")?;
    let mut bytes = dump_planned(&packetize(2, 300, 65_534, 7, 90_000, 0));
    bytes.extend_from_slice(&[0, 20, 0, 12]);
    let (root, imported) = import_bytes(&base, &bytes)?;
    let report = success(command("continuity", &root, &imported).output()?)?;
    assert_eq!(field(&report, "container_end")?, "framing_refused");
    assert_eq!(field(&report, "absence_certifiable")?, "false");
    assert_eq!(field(&report, "import_complete")?, "true");
    assert!(report.contains("first_picture=verified"));
    for args in [
        ["--max-source-bytes", "1"],
        ["--window-packets", "1"],
        ["--reorder-tolerance", "128"],
        ["--output", "unrequested"],
    ] {
        let refused = command("continuity", &root, &imported)
            .args(args)
            .output()?;
        assert!(!refused.status.success());
        assert!(!text(&refused).contains("verified_windows="));
    }
    Ok(())
}

#[test]
fn continuity_interval_accounts_for_gaps_outside_the_displayed_page() -> TestResult {
    let base = directory("continuity-query")?;
    let mut packets = packetize(4, 300, 65_534, 7, 90_000, 500);
    let first_ns = u64::from(packets[0].offset_ms) * 1_000_000;
    let last_ns = u64::from(packets.last().ok_or("empty source")?.offset_ms) * 1_000_000;
    packets.remove(46);
    let (root, imported) = import_bytes(&base, &dump_planned(&packets))?;
    let query = |from: u64, through: u64| {
        command("continuity", &root, &imported)
            .args(["--window-packets", "16", "--window-offset", "999"])
            .arg("--from-offset-ns")
            .arg(from.to_string())
            .arg("--through-offset-ns")
            .arg(through.to_string())
            .output()
    };
    let spanning = success(query(first_ns, last_ns)?)?;
    assert_eq!(field(&spanning, "query_transport")?, "gap_overlap");
    assert_eq!(field(&spanning, "query_gap_windows")?, "1");
    assert!(spanning.contains("start_sequence=65572 end_sequence=65587"));
    assert!(!spanning.lines().any(|l| l.starts_with("window=")));

    let clean = success(query(first_ns + 1, first_ns + 2)?)?;
    assert_eq!(field(&clean, "query_transport")?, "verified");
    assert_eq!(field(&clean, "absence_certifiable")?, "false");
    for (from, through) in [(0, first_ns - 1), (last_ns + 1, last_ns + 1)] {
        let outside = success(query(from, through)?)?;
        assert_eq!(
            field(&outside, "query_transport")?,
            "outside_verified_coverage"
        );
    }
    assert!(!query(last_ns, first_ns)?.status.success());
    let missing = command("continuity", &root, &imported)
        .args(["--through-offset-ns", "0"])
        .output()?;
    assert!(!missing.status.success());
    Ok(())
}

#[test]
fn inspections_preserve_committed_effects_on_success_and_refusal() -> TestResult {
    use fss_core::{
        ContentDigest, EffectIntent, EffectState, IdempotencyKey, ObligationId, OperationId,
        TimestampNs,
    };
    use fss_reference::ReferenceDeployment;
    use fss_reference::reference_deployment::{RELATIVE_PATH_EFFECTS, RELATIVE_PATH_LEDGER};

    let base = directory("continuity-effects")?;
    let bytes = dump_planned(&packetize(2, 300, 65_534, 7, 90_000, 0));
    let (root, imported) = import_bytes(&base, &bytes)?;
    let cx = super::rtpdump_support::cx()?;
    let mut deployment = ReferenceDeployment::reopen(&root, "site:rtp-cli", &cx)?;
    let intent = EffectIntent::new(
        OperationId::parse("operation:continuity-unrelated")?,
        IdempotencyKey::parse("idempotency:continuity-unrelated")?,
        "fixture:notification",
        ContentDigest::sha256(b"pending notification"),
        ContentDigest::sha256(b"notification authority"),
    )?;
    deployment.effects_mut().prepare(
        intent.clone(),
        ObligationId::parse("obligation:continuity-unrelated")?,
        "notification observed",
        TimestampNs(1),
    )?;
    deployment.effects_mut().transition(
        &intent.operation_id,
        EffectState::Committed,
        TimestampNs(2),
        None,
        None,
    )?;
    drop(deployment);

    let effects = root.join(RELATIVE_PATH_EFFECTS);
    let ledger = root.join(RELATIVE_PATH_LEDGER);
    let effects_before = std::fs::read(&effects)?;
    let ledger_before = std::fs::read(&ledger)?;
    for mode in ["inspect", "continuity"] {
        let report = success(command(mode, &root, &imported).output()?)?;
        assert_eq!(field(&report, "container_end")?, "ended");
        assert_eq!(std::fs::read(&effects)?, effects_before);
        assert_eq!(std::fs::read(&ledger)?, ledger_before);
        let refused = command(mode, &root, &imported)
            .args(["--max-source-bytes", "1"])
            .output()?;
        assert!(!refused.status.success());
        assert_eq!(std::fs::read(&effects)?, effects_before);
        assert_eq!(std::fs::read(&ledger)?, ledger_before);
    }
    Ok(())
}

#[test]
fn inspections_refuse_an_empty_directory_without_initializing_it() -> TestResult {
    let root = directory("continuity-empty")?;
    let pin = fss_core::ContentDigest::sha256(b"missing import").to_string();
    for mode in ["inspect", "continuity"] {
        let result = command(mode, &root, &pin).output()?;
        assert!(!result.status.success());
        assert!(std::fs::read_dir(&root)?.next().is_none());
    }
    Ok(())
}

#[test]
fn multiple_source_restarts_have_independent_generation_pages() -> TestResult {
    use super::rtpdump_support::Planned;
    let base = directory("continuity-restarts")?;
    let mut packets = Vec::new();
    for epoch in 0..33_u32 {
        for sequence in 1..=4_u16 {
            packets.push(Planned {
                seq: sequence,
                timestamp: epoch * 3600,
                ssrc: 7 + epoch,
                offset_ms: epoch * 40 + u32::from(sequence),
                marker: false,
                payload: vec![0x09, 0xf0],
                vcl: false,
            });
        }
    }
    let (root, imported) = import_bytes(&base, &dump_planned(&packets))?;
    let first = success(command("continuity", &root, &imported).output()?)?;
    assert_eq!(field(&first, "generations")?, "33");
    assert_eq!(
        first
            .lines()
            .filter(|l| l.starts_with("generation="))
            .count(),
        32
    );
    assert_eq!(field(&first, "next_generation_offset")?, "32");
    let final_page = success(
        command("continuity", &root, &imported)
            .args(["--generation-offset", "32", "--window-offset", "9999"])
            .output()?,
    )?;
    assert_eq!(field(&final_page, "generations")?, "33");
    assert!(final_page.lines().any(|l| l.starts_with("generation=33 ")));
    assert!(!final_page.contains("next_generation_offset="));
    assert_eq!(field(&first, "windows")?, field(&final_page, "windows")?);
    Ok(())
}
