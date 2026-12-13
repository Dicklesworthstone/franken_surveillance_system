#![forbid(unsafe_code)]
//! Differential checks on synthetic, capability-filtered projections (FSS-166).
//! The only foreign executable runs under a test-only LabSession.

#[path = "networkx/corpus.rs"]
mod corpus;
#[path = "networkx/peer.rs"]
mod peer;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[test]
fn reject_faults_and_settle_the_lab_obligation() -> Result {
    peer::faults()
}

#[test]
fn refuse_stale_redacted_and_over_budget_expansion() -> Result {
    corpus::faults()
}

#[test]
fn compare_sealed_networkx_with_authorized_rust_and_reference() -> Result {
    // A different archive (including a fault-injected oracle) may reuse
    // this target directory with older file timestamps.
    println!(
        "\nFSS166_SOURCE {}",
        option_env!("FSS166_SOURCE").unwrap_or("direct-test")
    );
    let rows = corpus::generate()?;
    let input = rows
        .iter()
        .map(|r| r.request.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    let response = peer::run(&input)?;
    println!();
    let lines = response.lines().collect::<Vec<_>>();
    assert_eq!(rows.len(), lines.len());
    let mismatches = rows
        .iter()
        .zip(lines)
        .filter_map(|(row, line)| row.compare(line).err())
        .collect::<Vec<_>>();
    if let Some(error) = mismatches.into_iter().next() {
        return Err(error);
    }
    Ok(())
}
