#![forbid(unsafe_code)]
//! GRAPH-INV-008. A witness follows the answer through execution and replay.

use fss_core::{ContentDigest, GraphAlgorithmWitness, LedgerAnchor};
use fss_graph_algorithms::{
    GraphBudget, GraphBuilder, analyse_bridges, bridges,
    certified::{self, Budget, Meter},
    paths::{self, SP_IDENTITY},
    weighted::{Orientation, WeightedGraphBuilder},
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Budget = Budget::new(100_000, 1_000);

fn start() -> LedgerAnchor {
    LedgerAnchor::genesis("site:graph-witness")
}

fn run() -> Test<certified::CertifiedRun<paths::ShortestPathOutput>> {
    let mut builder = WeightedGraphBuilder::directed("cost");
    builder.add_node("a").add_node("b").add_arc("a", "b", 7);
    Ok(paths::shortest_paths(
        &builder.build()?,
        "a",
        Some("b"),
        LIMIT,
    )?)
}

fn alter(w: &GraphAlgorithmWitness, from: &str, to: &str) -> Test<GraphAlgorithmWitness> {
    let json = w.to_canonical_json("generation:clock-1", "generation:stream-1")?;
    let changed = json.replacen(from, to, 1);
    assert_ne!(changed, json);
    Ok(GraphAlgorithmWitness::from_json(&changed)?)
}

#[test]
fn completed_runs_cannot_lend_their_witness_to_modified_answers() -> Test {
    let mut answer = run()?;
    answer.output.reachable[1].distance = 3;
    assert!(answer.witness("route", start()).is_err());
    Ok(())
}

#[test]
fn issuance_preserves_the_original_inputs_and_decisions() -> Test {
    let answer = run()?;
    let witness = answer.witness("route", start())?;
    assert_eq!(witness.input_digest(), answer.input_digest);
    assert_eq!(witness.decision_path_digest(), answer.decision_path_digest);
    assert_ne!(answer.input_digest, ContentDigest::sha256(b"replacement"));
    let bound = paths::sp_bound(Orientation::Directed, 2, 1);
    let missing: Vec<_> = bound
        .iter()
        .copied()
        .filter(|r| r.0 != certified::OUTPUT_ENTRIES)
        .collect();
    assert!(certified::check_witness(&witness, &SP_IDENTITY, &missing).is_err());
    assert!(
        certified::check_witness(
            &witness,
            &SP_IDENTITY,
            &[bound.as_slice(), bound.as_slice()].concat()
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn stopped_or_undercharged_results_cannot_pass_the_bound_check() -> Test {
    let answer = run()?;
    let w = answer.witness("route", start())?;
    let bound = paths::sp_bound(Orientation::Directed, 2, 1);
    certified::check_witness(&w, &SP_IDENTITY, &bound)?;
    for other in [
        alter(&w, "completed", "cancelled")?,
        alter(&w, r#""exactness":"exact""#, r#""exactness":"approximate""#)?,
        alter(
            &w,
            &format!(r#""operations":{}"#, answer.operations),
            r#""operations":0"#,
        )?,
        alter(&w, r#""operations":"#, r#""unregistered":"#)?,
        alter(
            &w,
            r#""dominantOperationCounts":{"#,
            r#""dominantOperationCounts":{"output_entries":1,"#,
        )?,
        alter(&w, r#""errorBound":null"#, r#""errorBound":0.75"#)?,
    ] {
        assert!(certified::check_witness(&other, &SP_IDENTITY, &bound).is_err());
    }
    Ok(())
}

#[test]
fn excessive_or_overflowing_charges_leave_no_partial_counter() -> Test {
    let mut meter = Meter::new(&SP_IDENTITY, Budget::new(u64::MAX, 1));
    meter.tick_n("first", u64::MAX)?;
    assert!(meter.tick("second").is_err());
    assert!(meter.tick("first").is_err());
    assert_eq!(meter.operations(), u64::MAX);
    let mut small = Meter::new(&SP_IDENTITY, Budget::new(1, 1));
    assert!(small.tick_n("first", 2).is_err());
    assert_eq!(small.operations(), 0);
    small.tick("first")?;
    Ok(())
}

#[test]
fn bridge_replay_checks_the_method_and_charged_dimensions() -> Test {
    let mut b = GraphBuilder::new();
    b.add_node("a").add_node("b").add_edge("a", "b");
    let graph = b.build()?;
    let mut run = analyse_bridges(&graph, Some("a"), GraphBudget::registered(&graph))?;
    let w = run.witness("bridge", start())?;
    bridges::check_witness_bound(&w)?;
    for other in [
        alter(&w, w.implementation_id(), "test:other-bridge")?,
        alter(&w, w.policy_id(), "test:other-policy")?,
        alter(&w, "completed", "cancelled")?,
        alter(&w, r#""operations":4"#, r#""operations":0"#)?,
        alter(
            &w,
            &format!(r#""output_entries":{}"#, run.output_entries),
            r#""output_entries":99999"#,
        )?,
    ] {
        assert!(bridges::check_witness_bound(&other).is_err());
    }
    run.output.bridges.clear();
    assert!(run.witness("bridge", start()).is_err());
    Ok(())
}
