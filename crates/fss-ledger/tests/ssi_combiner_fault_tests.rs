#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T11` Island 4: `DeterministicCommitCombiner` SSI Write-Skew, Phantom Conflict,
//! Legal-Hold Supremacy (`INV-012`), Alert/Handoff Overlap, and Linearizable Oracle Suite.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{
    BatchId, CaptureInterval, Completeness, ContentDigest, CoverageContinuity, CoverageStopReason,
    CoverageWitness, EvidenceDelta, LedgerAnchor, ObjectId, Plane, TimestampNs,
};
use fss_ledger::{
    CombiningRoundOutcome, CommitIntent, ConflictKind, DeterministicCommitCombiner,
    IntentAuthorityContext, IntentOutcome, LedgerOracle, NegativeWitness, OracleLimits,
    PositiveWitness, SemanticWitness,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct JsonlLogger {
    path: Option<PathBuf>,
}

impl JsonlLogger {
    fn open(file_name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let path = match env::var("FSS_TEST_LOG_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                let d = PathBuf::from(dir);
                fs::create_dir_all(&d)?;
                Some(d.join(file_name))
            }
            _ => None,
        };
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        seed: u64,
        latency_ms: u64,
        input_digest: &str,
        output_digest: &str,
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let err_json = match error_code {
            Some(c) => format!("\"{c}\""),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T11\",\"test_name\":\"{test_name}\",\"step_id\":\"{step_id}\",\"correlation_id\":\"{correlation_id}\",\"plane\":\"authority\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":0,\"input_digest\":\"{input_digest}\",\"output_digest\":\"{output_digest}\",\"outcome\":\"{outcome}\",\"error_code\":{err_json},\"detail\":\"{detail}\"}}"
        );
        if let Some(path) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

fn d(label: &str) -> ContentDigest {
    ContentDigest::sha256(label.as_bytes())
}

fn delta(
    delta_id: &str,
    object_id: &str,
    prior_generation: Option<u64>,
    new_generation: u64,
    plane: Plane,
) -> Result<EvidenceDelta, Box<dyn std::error::Error>> {
    Ok(EvidenceDelta {
        delta_id: delta_id.to_owned(),
        family: "source_evidence".to_owned(),
        object_id: ObjectId::parse(object_id)?,
        prior_generation,
        new_generation,
        validity: CaptureInterval::new(TimestampNs(100), TimestampNs(200))?,
        plane,
        payload_digest: d(&format!("{delta_id}:{object_id}:{new_generation}")),
        witness_digest: None,
        operation_id: None,
    })
}

fn coverage(anchor: LedgerAnchor, certified: bool) -> CoverageWitness {
    let domain: BTreeSet<String> = ["sensor:cam-front".to_owned(), "sensor:cam-rear".to_owned()]
        .into_iter()
        .collect();
    let observed = if certified {
        domain.clone()
    } else {
        ["sensor:cam-front".to_owned()].into_iter().collect()
    };
    CoverageWitness {
        anchor,
        authorized_domain: domain,
        observed_domain: observed,
        excluded_domain: BTreeSet::new(),
        continuity: if certified {
            CoverageContinuity::Continuous
        } else {
            CoverageContinuity::Gapped
        },
        completeness: if certified {
            Completeness::Complete
        } else {
            Completeness::Partial
        },
        negative_predicate: "no_active_legal_hold".to_owned(),
        stop_reason: if certified {
            CoverageStopReason::Complete
        } else {
            CoverageStopReason::SourceGap
        },
        authorized_generation: 2,
        observed_generation: 2,
    }
}

#[test]
fn rc_t11_ssi_evidence_hold_vs_retention_delete_write_skew_and_phantom() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("RC-T11_ssi_combiner.jsonl")?;

    let mut oracle_a = LedgerOracle::new("site-rc17-ssi", OracleLimits::CEILING)?;
    let mut oracle_b = LedgerOracle::new("site-rc17-ssi", OracleLimits::CEILING)?;

    let seed_batch = oracle_a.prepare_batch(
        BatchId::parse("batch:seed-rc17-ssi")?,
        vec![
            delta(
                "d-clip-init",
                "obj:clip-evidence-01",
                None,
                1,
                Plane::Authority,
            )?,
            delta(
                "d-holdreg-init",
                "obj:hold-register-01",
                None,
                1,
                Plane::Authority,
            )?,
            delta(
                "d-handoff-init",
                "obj:handoff-cursor-01",
                None,
                1,
                Plane::Cognition,
            )?,
        ],
        vec![],
    )?;
    oracle_a.append(seed_batch.clone())?;
    oracle_b.append(seed_batch)?;

    let anchor1 = oracle_a.head_anchor().clone();
    let hist1 = oracle_a.head_history_root();
    let clip_id = ObjectId::parse("obj:clip-evidence-01")?;
    let hold_reg_id = ObjectId::parse("obj:hold-register-01")?;
    let hold_token_id = ObjectId::parse("obj:hold-token-99")?;

    let pos_clip = SemanticWitness::Positive(PositiveWitness::from_oracle(&oracle_a, 1, &clip_id)?);
    let pos_hold_reg =
        SemanticWitness::Positive(PositiveWitness::from_oracle(&oracle_a, 1, &hold_reg_id)?);
    let neg_hold_token = SemanticWitness::Negative(NegativeWitness::from_oracle(
        &oracle_a,
        1,
        &hold_token_id,
        coverage(anchor1.clone(), true),
    )?);

    let auth = IntentAuthorityContext::active(1, 1, [Plane::Authority, Plane::Cognition]);

    // Classic SSI write-skew race (disjoint write sets!):
    //   - `intent:01-evidence-hold` reads `clip-evidence-01` and writes `hold-register-01` + `hold-token-99`
    //   - `intent:02-retention-delete` reads `hold-register-01` (sees no hold!) and deletes `clip-evidence-01`
    let hold_intent = CommitIntent {
        intent_id: "intent:01-evidence-hold".to_owned(),
        basis_anchor: anchor1.clone(),
        basis_history_root: hist1,
        read_witnesses: vec![pos_clip],
        writes: vec![
            delta(
                "d-hold-reg-2",
                "obj:hold-register-01",
                Some(1),
                2,
                Plane::Authority,
            )?,
            delta(
                "d-hold-tok-1",
                "obj:hold-token-99",
                None,
                1,
                Plane::Authority,
            )?,
        ],
        child_roots: vec![d("child:legal-hold-01")],
        authority: auth.clone(),
    };
    let delete_intent = CommitIntent {
        intent_id: "intent:02-retention-delete".to_owned(),
        basis_anchor: anchor1.clone(),
        basis_history_root: hist1,
        read_witnesses: vec![pos_hold_reg],
        writes: vec![delta(
            "d-clip-tombstone-2",
            "obj:clip-evidence-01",
            Some(1),
            2,
            Plane::Authority,
        )?],
        child_roots: vec![d("child:retention-del-01")],
        authority: auth.clone(),
    };

    let mut comb_a = DeterministicCommitCombiner::new();
    let mut comb_b = DeterministicCommitCombiner::new();

    // Submit in BOTH orders to prove strict submission-order invariance!
    let out_a = comb_a.execute_round_oracle(
        &mut oracle_a,
        vec![hold_intent.clone(), delete_intent.clone()],
        false,
    )?;
    let out_b = comb_b.execute_round_oracle(
        &mut oracle_b,
        vec![delete_intent, hold_intent.clone()],
        false,
    )?;
    assert_eq!(
        out_a, out_b,
        "SSI combining must be bit-identical across submission orders"
    );
    assert_eq!(oracle_a.head_history_root(), oracle_b.head_history_root());

    let CombiningRoundOutcome::Committed { outcomes, .. } = out_a else {
        return Err("expected Committed round for hold-vs-delete race".into());
    };
    let skew_ids = ["intent:01-evidence-hold", "intent:02-retention-delete"];
    let committed_skew = skew_ids
        .into_iter()
        .filter(|id| matches!(outcomes.get(*id), Some(IntentOutcome::Committed(_))))
        .count();
    let aborted_skew = skew_ids
        .into_iter()
        .filter(|id| {
            matches!(
                outcomes.get(*id),
                Some(IntentOutcome::Aborted(cw))
                    if matches!(
                        cw.kind,
                        ConflictKind::PositiveReadStale | ConflictKind::SsiDangerousWriteSkew
                    )
            )
        })
        .count();
    assert_eq!(
        committed_skew, 1,
        "exactly ONE intent in the hold-vs-delete SSI write-skew cycle may commit"
    );
    assert_eq!(
        aborted_skew, 1,
        "the competing write-skew intent MUST abort with PositiveReadStale/SsiDangerousWriteSkew"
    );

    // Case B (Legal-Hold Supremacy under INV-012 + Phantom / Gapped-Absence Refusal):
    // Establish an active legal hold on a fresh evidence clip (`obj:held-clip-02`) at seq 2, then
    // verify that stale positive-read delete, phantom negative-read delete, AND gapped-coverage
    // delete ALL abort while replaying the legal hold returns IdempotentReplay!
    let mut oracle_hold = LedgerOracle::new("site-rc17-hold", OracleLimits::CEILING)?;
    let seed_hold = oracle_hold.prepare_batch(
        BatchId::parse("batch:seed-hold-02")?,
        vec![
            delta("d-hc-init", "obj:held-clip-02", None, 1, Plane::Authority)?,
            delta("d-hr-init", "obj:hold-reg-02", None, 1, Plane::Authority)?,
        ],
        vec![],
    )?;
    oracle_hold.append(seed_hold)?;
    let h_anchor1 = oracle_hold.head_anchor().clone();
    let h_hist1 = oracle_hold.head_history_root();
    let held_clip_id = ObjectId::parse("obj:held-clip-02")?;
    let held_reg_id = ObjectId::parse("obj:hold-reg-02")?;
    let pos_hc = SemanticWitness::Positive(PositiveWitness::from_oracle(
        &oracle_hold,
        1,
        &held_clip_id,
    )?);
    let pos_hr =
        SemanticWitness::Positive(PositiveWitness::from_oracle(&oracle_hold, 1, &held_reg_id)?);
    let neg_hold_tok2 = SemanticWitness::Negative(NegativeWitness::from_oracle(
        &oracle_hold,
        1,
        &hold_token_id,
        coverage(h_anchor1.clone(), true),
    )?);

    let mut comb_hold = DeterministicCommitCombiner::new();
    let legal_hold_commit = CommitIntent {
        intent_id: "intent:legal-hold-02".to_owned(),
        basis_anchor: h_anchor1.clone(),
        basis_history_root: h_hist1,
        read_witnesses: vec![pos_hc],
        writes: vec![
            delta("d-hr-2", "obj:hold-reg-02", Some(1), 2, Plane::Authority)?,
            delta("d-ht-1", "obj:hold-token-99", None, 1, Plane::Authority)?,
        ],
        child_roots: vec![d("child:legal-hold-02")],
        authority: auth.clone(),
    };
    let h_round1 =
        comb_hold.execute_round_oracle(&mut oracle_hold, vec![legal_hold_commit.clone()], false)?;
    assert!(matches!(h_round1, CombiningRoundOutcome::Committed { .. }));

    let stale_pos_delete = CommitIntent {
        intent_id: "intent:02-stale-pos-delete".to_owned(),
        basis_anchor: h_anchor1.clone(),
        basis_history_root: h_hist1,
        read_witnesses: vec![pos_hr],
        writes: vec![delta(
            "d-hc-tomb-pos",
            "obj:held-clip-02",
            Some(1),
            2,
            Plane::Authority,
        )?],
        child_roots: vec![],
        authority: auth.clone(),
    };
    let phantom_delete = CommitIntent {
        intent_id: "intent:03-phantom-retention-delete".to_owned(),
        basis_anchor: h_anchor1.clone(),
        basis_history_root: h_hist1,
        read_witnesses: vec![neg_hold_tok2],
        writes: vec![delta(
            "d-hc-tomb-phantom",
            "obj:held-clip-02",
            Some(1),
            2,
            Plane::Authority,
        )?],
        child_roots: vec![],
        authority: auth.clone(),
    };
    let uncert_neg = SemanticWitness::Negative(NegativeWitness::from_oracle(
        &oracle_hold,
        oracle_hold.head_anchor().commit_sequence,
        &ObjectId::parse("obj:unknown-hold-77")?,
        coverage(oracle_hold.head_anchor().clone(), false),
    )?);
    let uncert_delete = CommitIntent {
        intent_id: "intent:04-gapped-absence-delete".to_owned(),
        basis_anchor: oracle_hold.head_anchor().clone(),
        basis_history_root: oracle_hold.head_history_root(),
        read_witnesses: vec![uncert_neg],
        writes: vec![delta(
            "d-hc-tomb-gapped",
            "obj:held-clip-02",
            Some(1),
            2,
            Plane::Authority,
        )?],
        child_roots: vec![],
        authority: auth,
    };

    let round2 = comb_hold.execute_round_oracle(
        &mut oracle_hold,
        vec![
            stale_pos_delete,
            phantom_delete,
            uncert_delete,
            legal_hold_commit,
        ],
        false,
    )?;
    let CombiningRoundOutcome::NoNewCommit { outcomes: out2, .. } = round2 else {
        return Err("expected NoNewCommit when all 3 deletes conflict and hold replays".into());
    };
    assert!(matches!(
        out2.get("intent:02-stale-pos-delete"),
        Some(IntentOutcome::Aborted(cw)) if cw.kind == ConflictKind::PositiveReadStale
    ));
    assert!(matches!(
        out2.get("intent:03-phantom-retention-delete"),
        Some(IntentOutcome::Aborted(cw)) if cw.kind == ConflictKind::NegativePhantomWrite
    ));
    assert!(matches!(
        out2.get("intent:04-gapped-absence-delete"),
        Some(IntentOutcome::Aborted(cw)) if cw.kind == ConflictKind::UncertifiedAbsenceBasis
    ));
    assert!(matches!(
        out2.get("intent:legal-hold-02"),
        Some(IntentOutcome::IdempotentReplay(_))
    ));
    let _ = neg_hold_token;

    logger.emit(
        "rc_t11_ssi_evidence_hold_vs_retention_delete_write_skew_and_phantom",
        "hold_vs_delete_write_skew_phantom_and_gapped_absence",
        "corr:rc-t11:ssi:hold-delete",
        1712,
        started.elapsed().as_millis() as u64,
        &hist1.to_string(),
        &oracle_a.head_history_root().to_string(),
        "pass",
        None,
        "write_skew=aborted phantom=aborted gapped_absence=aborted legal_hold=preserved",
    )?;
    Ok(())
}

#[test]
fn rc_t11_ssi_overlapping_alerts_handoffs_and_200_round_linearizable_oracle() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("RC-T11_ssi_combiner.jsonl")?;

    let mut oracle_fwd = LedgerOracle::new("site-rc17-lin", OracleLimits::CEILING)?;
    let mut oracle_rev = LedgerOracle::new("site-rc17-lin", OracleLimits::CEILING)?;
    let mut oracle_serial = LedgerOracle::new("site-rc17-lin", OracleLimits::CEILING)?;

    let slot_names = [
        "obj:alert-slot-0",
        "obj:alert-slot-1",
        "obj:handoff-slot-2",
        "obj:hold-slot-3",
        "obj:retention-slot-4",
    ];
    let mut init_deltas = Vec::new();
    for (idx, name) in slot_names.iter().enumerate() {
        init_deltas.push(delta(
            &format!("init-{idx}"),
            name,
            None,
            1,
            Plane::Authority,
        )?);
    }
    let seed_batch =
        oracle_fwd.prepare_batch(BatchId::parse("batch:seed-lin")?, init_deltas, vec![])?;
    oracle_fwd.append(seed_batch.clone())?;
    oracle_rev.append(seed_batch.clone())?;
    oracle_serial.append(seed_batch)?;

    let mut comb_fwd = DeterministicCommitCombiner::new();
    let mut comb_rev = DeterministicCommitCombiner::new();
    let mut comb_serial = DeterministicCommitCombiner::new();
    let auth = IntentAuthorityContext::active(1, 1, [Plane::Authority, Plane::Cognition]);

    let mut gens = [1_u64; 5];
    let mut rng_state: u64 = 0x5510_1711_cafe_babe;
    let mut next_u64 = || -> u64 {
        rng_state = rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };

    let mut total_committed = 0_u64;
    let mut total_aborted = 0_u64;

    for round in 0..200_u64 {
        let anchor = oracle_fwd.head_anchor().clone();
        let hist = oracle_fwd.head_history_root();
        let seq = anchor.commit_sequence;

        let mut intents = Vec::with_capacity(3);
        for k in 0..3_usize {
            let read_idx = (next_u64() as usize) % slot_names.len();
            let write_idx = (next_u64() as usize) % slot_names.len();
            let read_obj = ObjectId::parse(slot_names[read_idx])?;
            let read_w = SemanticWitness::Positive(PositiveWitness::from_oracle(
                &oracle_fwd,
                seq,
                &read_obj,
            )?);
            let prior_g = gens[write_idx];
            intents.push(CommitIntent {
                intent_id: format!("intent:r{round:03}:k{k}"),
                basis_anchor: anchor.clone(),
                basis_history_root: hist,
                read_witnesses: vec![read_w],
                writes: vec![delta(
                    &format!("d-r{round:03}-k{k}-s{write_idx}"),
                    slot_names[write_idx],
                    Some(prior_g),
                    prior_g + 1,
                    Plane::Authority,
                )?],
                child_roots: vec![d(&format!("child:r{round}:k{k}"))],
                authority: auth.clone(),
            });
        }

        let mut rev_intents = intents.clone();
        rev_intents.reverse();

        let out_fwd = comb_fwd.execute_round_oracle(&mut oracle_fwd, intents.clone(), false)?;
        let out_rev = comb_rev.execute_round_oracle(&mut oracle_rev, rev_intents, false)?;
        assert_eq!(
            out_fwd, out_rev,
            "round {round}: reversed submission order diverged"
        );
        assert_eq!(
            oracle_fwd.head_history_root(),
            oracle_rev.head_history_root()
        );

        // Verify exact linearizable serial equivalence on the winning subset!
        if let CombiningRoundOutcome::Committed { outcomes, .. } = out_fwd {
            let mut winners = Vec::new();
            for intent in &intents {
                match outcomes.get(&intent.intent_id) {
                    Some(IntentOutcome::Committed(_)) => {
                        total_committed += 1;
                        winners.push(intent.clone());
                    }
                    Some(IntentOutcome::Aborted(_)) => {
                        total_aborted += 1;
                    }
                    _ => {}
                }
            }
            for w in &winners {
                for ev in &w.writes {
                    if let Some(pos) = slot_names.iter().position(|&s| s == ev.object_id.as_str()) {
                        gens[pos] = ev.new_generation;
                    }
                }
            }
            // Replay winning intents cleanly through serial oracle in one deterministic round
            // and verify exact root equality!
            let serial_out =
                comb_serial.execute_round_oracle(&mut oracle_serial, winners, false)?;
            assert!(matches!(
                serial_out,
                CombiningRoundOutcome::Committed { .. }
            ));
            assert_eq!(
                oracle_fwd.head_history_root(),
                oracle_serial.head_history_root(),
                "round {round}: linearizable serial history root diverged"
            );
        }
    }

    assert!(total_committed >= 200, "expected >= 200 committed intents");
    assert!(
        total_aborted >= 50,
        "expected >= 50 SSI write-skew/write-write aborts"
    );

    logger.emit(
        "rc_t11_ssi_overlapping_alerts_handoffs_and_200_round_linearizable_oracle",
        "200_round_linearizable_serial_equivalence",
        "corr:rc-t11:ssi:200-rounds",
        1713,
        started.elapsed().as_millis() as u64,
        &d("200-randomized-ssi-rounds").to_string(),
        &oracle_fwd.head_history_root().to_string(),
        "pass",
        None,
        &format!("rounds=200 committed={total_committed} aborted={total_aborted} order_invariant=true linearizable=true"),
    )?;
    Ok(())
}
