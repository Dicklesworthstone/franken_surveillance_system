#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Comprehensive contract, exhaustive brute-force oracle differential, and fault-injection
//! suite for `FSS-216`: Expected Decision-Loss and Value-of-Information Reference Scheduler.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use fss_core::{
    BudgetVector, ContentDigest, KnowledgeState, LedgerAnchor, MissionId, SessionId, TimestampNs,
    reference_contract_basis,
};
use fss_reference::voi_scheduler::{
    HardClampKind, HardClampViolation, PPM_SCALE, ProbeDisposition, VoiAction, VoiDecision,
    VoiHypothesis, VoiProbe, VoiRecommendation, VoiScheduleRequest, VoiSchedulerError,
    VoiStopRulePolicy, schedule_voi,
};

type TestResult = Result<(), Box<dyn Error>>;

/// Retain only the synthetic fixture's stable labels, digests and scalar results.
/// The agent lane checks the seven distinct decisions independently of libtest's totals.
fn record_case(schedule: &str, request: &VoiScheduleRequest, decision: &VoiDecision) -> TestResult {
    let mut reordered = request.clone();
    reordered.hypotheses.reverse();
    reordered.actions.reverse();
    reordered.probes.reverse();
    let replay = schedule_voi(&reordered)?;
    assert_eq!(decision, &replay);
    assert_eq!(decision.protected_worlds_retained, ["h:covert_intruder"]);
    assert!(!decision.grants_effect_authority);
    let side = decision
        .evaluated_probes
        .iter()
        .find(|probe| probe.probe_id == "probe:side_camera_corroborate");
    let selected = match &decision.recommendation {
        VoiRecommendation::ExecuteProbe { probe_id, .. } => probe_id.as_str(),
        VoiRecommendation::ActNow { action_id, .. } => action_id.as_str(),
        VoiRecommendation::AbstainStaleOrExpired { reason }
        | VoiRecommendation::WaitOrWatch { reason, .. }
        | VoiRecommendation::StopAndEscalate { reason } => *reason,
    };
    println!(
        concat!(
            "TEST-AGENT-CASE-001 ",
            r#"{{"version":1,"schedule":"{}","nowNs":{},"revision":{},"basis":"{}","#,
            r#""anchor":"{}","world":"{}","protected":"{}","authority":{},"recommendation":"{}","#,
            r#""selected":"{}","riskMicro":{},"sideProbe":"{}","shared":{},"evoiMicro":{},"#,
            r#""decision":"{}","replay":"{}"}}"#
        ),
        schedule,
        request.now_ns.0,
        decision.investigation_revision,
        decision.contract_basis_digest,
        decision.authority_root,
        decision.world_envelope_digest,
        decision.protected_worlds_retained[0],
        decision.grants_effect_authority,
        decision.recommendation.kind_str(),
        selected,
        decision
            .current_bayes_risk_micro
            .map_or_else(|| "null".to_owned(), |risk| risk.to_string()),
        side.map_or("not_evaluated", |probe| probe.disposition.as_str()),
        side.is_some_and(|probe| probe.shared_domain_discounted),
        side.map_or_else(|| "null".to_owned(), |probe| probe.evoi_micro.to_string()),
        decision.decision_digest,
        replay.decision_digest,
    );
    Ok(())
}

fn budget(tokens: u64, latency_ms: u64) -> Result<BudgetVector, Box<dyn Error>> {
    Ok(BudgetVector::builder()
        .tokens(tokens)
        .latency_ms(latency_ms)
        .bytes(1_048_576)
        .model_calls(10)
        .cpu_millis(5_000)
        .storage_operations(64)
        .build()?)
}

fn base_request() -> Result<VoiScheduleRequest, Box<dyn Error>> {
    // Three competing worlds:
    //   h:benign_resident  (600_000 ppm)
    //   h:wildlife         (250_000 ppm)
    //   h:covert_intruder  (150_000 ppm, protected_high_loss = true)
    let hypotheses = vec![
        VoiHypothesis {
            hypothesis_id: "h:benign_resident".to_owned(),
            epistemic_state: KnowledgeState::Estimated,
            prior_ppm: 600_000,
            protected_high_loss: false,
            shared_failure_domains: BTreeSet::from(["camera:front".to_owned()]),
        },
        VoiHypothesis {
            hypothesis_id: "h:wildlife".to_owned(),
            epistemic_state: KnowledgeState::Estimated,
            prior_ppm: 250_000,
            protected_high_loss: false,
            shared_failure_domains: BTreeSet::from(["camera:front".to_owned()]),
        },
        VoiHypothesis {
            hypothesis_id: "h:covert_intruder".to_owned(),
            epistemic_state: KnowledgeState::Unknown,
            prior_ppm: 150_000,
            protected_high_loss: true,
            shared_failure_domains: BTreeSet::from(["camera:front".to_owned()]),
        },
    ];

    // Candidate actions:
    //   act:dismiss         - cheap on benign/wildlife, catastrophic (1_000_000) on covert_intruder!
    //   act:soft_verify     - moderate loss everywhere (150_000 on benign/wildlife, 250_000 on intruder)
    //   act:urgent_alert    - 400_000 false-alarm burden on benign/wildlife, 20_000 on intruder
    let actions = vec![
        VoiAction {
            action_id: "act:dismiss".to_owned(),
            loss_micro_by_hypothesis: BTreeMap::from([
                ("h:benign_resident".to_owned(), 10_000),
                ("h:wildlife".to_owned(), 20_000),
                ("h:covert_intruder".to_owned(), 1_000_000),
            ]),
            hard_clamps: Vec::new(),
        },
        VoiAction {
            action_id: "act:soft_verify".to_owned(),
            loss_micro_by_hypothesis: BTreeMap::from([
                ("h:benign_resident".to_owned(), 150_000),
                ("h:wildlife".to_owned(), 150_000),
                ("h:covert_intruder".to_owned(), 250_000),
            ]),
            hard_clamps: Vec::new(),
        },
        VoiAction {
            action_id: "act:urgent_alert".to_owned(),
            loss_micro_by_hypothesis: BTreeMap::from([
                ("h:benign_resident".to_owned(), 400_000),
                ("h:wildlife".to_owned(), 400_000),
                ("h:covert_intruder".to_owned(), 20_000),
            ]),
            hard_clamps: Vec::new(),
        },
    ];

    // Independent second-camera discriminator strongly separates covert_intruder from benign/wildlife.
    let strong_probe = VoiProbe {
        probe_id: "probe:side_camera_corroborate".to_owned(),
        discriminator_id: "disc:side_camera_thermal".to_owned(),
        cost: budget(120, 250)?,
        cost_loss_equivalent_micro: 15_000,
        likelihood_ppm: BTreeMap::from([
            (
                "out:intruder_signature".to_owned(),
                BTreeMap::from([
                    ("h:benign_resident".to_owned(), 50_000),
                    ("h:wildlife".to_owned(), 50_000),
                    ("h:covert_intruder".to_owned(), 950_000),
                ]),
            ),
            (
                "out:benign_clear".to_owned(),
                BTreeMap::from([
                    ("h:benign_resident".to_owned(), 950_000),
                    ("h:wildlife".to_owned(), 950_000),
                    ("h:covert_intruder".to_owned(), 50_000),
                ]),
            ),
        ]),
        shared_failure_domains: BTreeSet::from(["camera:side".to_owned()]),
        hard_clamps: Vec::new(),
    };

    // Uninformative probe: identical likelihoods across all hypotheses (EVOI MUST be strictly 0!).
    let uninformative_probe = VoiProbe {
        probe_id: "probe:uninformative_noop".to_owned(),
        discriminator_id: "disc:constant".to_owned(),
        cost: budget(10, 10)?,
        cost_loss_equivalent_micro: 1_000,
        likelihood_ppm: BTreeMap::from([
            (
                "out:heads".to_owned(),
                BTreeMap::from([
                    ("h:benign_resident".to_owned(), 500_000),
                    ("h:wildlife".to_owned(), 500_000),
                    ("h:covert_intruder".to_owned(), 500_000),
                ]),
            ),
            (
                "out:tails".to_owned(),
                BTreeMap::from([
                    ("h:benign_resident".to_owned(), 500_000),
                    ("h:wildlife".to_owned(), 500_000),
                    ("h:covert_intruder".to_owned(), 500_000),
                ]),
            ),
        ]),
        shared_failure_domains: BTreeSet::from(["camera:aux".to_owned()]),
        hard_clamps: Vec::new(),
    };

    Ok(VoiScheduleRequest {
        contract_basis: reference_contract_basis(),
        mission_id: MissionId::parse("mission:perimeter-watch")?,
        session_id: SessionId::parse("session:voi-ref-001")?,
        investigation_id: "inv:driveway-001".to_owned(),
        investigation_revision: 3,
        basis_anchor: LedgerAnchor::genesis("site:home-voi"),
        world_envelope_digest: ContentDigest::sha256(b"world-envelope:v1"),
        now_ns: TimestampNs(1_000_000),
        anchor_valid_until_ns: TimestampNs(5_000_000),
        decision_deadline_ns: TimestampNs(4_000_000),
        remaining_budget: budget(1_000, 2_000)?,
        prior_evidence_failure_domains: BTreeSet::from(["camera:front".to_owned()]),
        compromised_failure_domains: BTreeSet::new(),
        hypotheses,
        actions,
        probes: vec![uninformative_probe, strong_probe],
        stop_policy: VoiStopRulePolicy {
            max_probes: 3,
            probes_executed: 0,
            min_evoi_micro: 5_000,
            max_act_expected_loss_micro: 200_000,
            max_protected_world_loss_micro: 300_000,
            shared_domain_discount_ppm: 500_000,
            allow_wait_or_watch: true,
        },
    })
}

/// Independent brute-force reference oracle for exact Bayes risk and EVOI in rational `u128`.
fn brute_force_evoi_ppm2(
    priors: &[u32],
    admissible_losses: &[Vec<u64>],
    likelihood_rows: &[Vec<u32>],
) -> (u128, u128) {
    let r0_ppm = admissible_losses
        .iter()
        .map(|row| {
            priors
                .iter()
                .zip(row)
                .map(|(&p, &l)| u128::from(p) * u128::from(l))
                .sum::<u128>()
        })
        .min()
        .unwrap_or(0);

    let r_post_ppm2: u128 = likelihood_rows
        .iter()
        .map(|like_row| {
            admissible_losses
                .iter()
                .map(|loss_row| {
                    priors
                        .iter()
                        .zip(like_row)
                        .zip(loss_row)
                        .map(|((&p, &q), &l)| u128::from(p) * u128::from(q) * u128::from(l))
                        .sum::<u128>()
                })
                .min()
                .unwrap_or(0)
        })
        .sum();

    let evoi_ppm2 = r0_ppm * u128::from(PPM_SCALE) - r_post_ppm2;
    (r0_ppm, evoi_ppm2)
}

#[test]
fn protected_world_clamp_filters_before_optimization_and_selects_high_evoi_probe() -> TestResult {
    let req = base_request()?;
    let dec = schedule_voi(&req)?;

    // Cognition only: never grants effect authority!
    assert!(!dec.grants_effect_authority);
    assert_eq!(
        dec.protected_worlds_retained,
        vec!["h:covert_intruder".to_owned()]
    );

    // `act:dismiss` has loss 1_000_000 > ceiling 300_000 on protected world `h:covert_intruder`:
    // MUST be hard-clamped BEFORE optimization even though its raw expected loss would be lower!
    assert_eq!(dec.clamped_actions.len(), 1);
    assert_eq!(dec.clamped_actions[0].action_id, "act:dismiss");
    assert!(
        dec.clamped_actions[0]
            .violations
            .iter()
            .any(|v| v.kind == HardClampKind::ProtectedWorldLoss)
    );

    // Among admissible actions (`act:soft_verify` = 165_000 micro, `act:urgent_alert` = 343_000 micro):
    assert_eq!(dec.admissible_actions.len(), 2);
    assert_eq!(dec.admissible_actions[0].action_id, "act:soft_verify");
    assert_eq!(dec.current_bayes_risk_micro, Some(165_000));

    // Uninformative probe has STRICTLY ZERO EVOI; strong side-camera probe beats cost and is chosen!
    let uninf = dec
        .evaluated_probes
        .iter()
        .find(|p| p.probe_id == "probe:uninformative_noop")
        .ok_or("missing uninformative probe")?;
    assert_eq!(uninf.evoi_ppm2, 0);
    assert_eq!(uninf.evoi_micro, 0);
    assert!(uninf.net_gain_micro < 0);

    let strong = dec
        .evaluated_probes
        .iter()
        .find(|p| p.probe_id == "probe:side_camera_corroborate")
        .ok_or("missing strong probe")?;
    assert_eq!(strong.disposition, ProbeDisposition::Admissible);
    assert!(!strong.shared_domain_discounted);
    assert!(strong.evoi_micro > 15_000);
    assert!(strong.net_gain_micro > 0);

    // Exact match against independent brute-force oracle:
    // Sorted hypothesis order: h:benign_resident (600k), h:covert_intruder (150k), h:wildlife (250k).
    let (oracle_r0, oracle_evoi) = brute_force_evoi_ppm2(
        &[600_000, 150_000, 250_000],
        &[
            vec![150_000, 250_000, 150_000], // act:soft_verify
            vec![400_000, 20_000, 400_000],  // act:urgent_alert
        ],
        &[
            vec![950_000, 50_000, 950_000], // out:benign_clear
            vec![50_000, 950_000, 50_000],  // out:intruder_signature
        ],
    );
    assert_eq!(dec.current_bayes_risk_ppm, Some(oracle_r0));
    assert_eq!(strong.evoi_ppm2, oracle_evoi);
    record_case("independent", &req, &dec)?;

    assert_eq!(
        dec.recommendation,
        VoiRecommendation::ExecuteProbe {
            probe_id: "probe:side_camera_corroborate".to_owned(),
            discriminator_id: "disc:side_camera_thermal".to_owned(),
            evoi_micro: strong.evoi_micro,
            net_gain_micro: strong.net_gain_micro,
        }
    );
    Ok(())
}

#[test]
fn exhaustive_seeded_differential_oracle_proves_exact_bayes_risk_and_nonnegative_evoi() -> TestResult
{
    // Deterministic LCG over 64 distinct 2-to-4 hypothesis × 2-to-3 action × 2-to-3 outcome instances.
    let mut state: u64 = 0xF552_1600_CAFE_BABE;
    let mut next_u64 = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };

    for case_idx in 0..64_u64 {
        let num_h = 2 + (next_u64() % 3) as usize; // 2..=4
        let num_a = 2 + (next_u64() % 2) as usize; // 2..=3
        let num_o = 2 + (next_u64() % 2) as usize; // 2..=3

        // Generate exact normalized integer priors summing to 1_000_000.
        let mut raw_p: Vec<u32> = (0..num_h).map(|_| 1 + (next_u64() % 100) as u32).collect();
        let raw_sum: u64 = raw_p.iter().map(|&x| u64::from(x)).sum();
        let mut priors: Vec<u32> = raw_p
            .iter()
            .map(|&x| ((u64::from(x) * u64::from(PPM_SCALE)) / raw_sum).max(1) as u32)
            .collect();
        let cur_sum: u32 = priors.iter().sum();
        if cur_sum < PPM_SCALE {
            priors[0] += PPM_SCALE - cur_sum;
        } else if cur_sum > PPM_SCALE {
            let excess = cur_sum - PPM_SCALE;
            raw_p[0] = priors[0].saturating_sub(excess).max(1);
            priors[0] = raw_p[0];
            let s2: u32 = priors.iter().sum();
            if s2 != PPM_SCALE {
                let last = priors.len() - 1;
                priors[last] = priors[last] + PPM_SCALE - s2;
            }
        }
        assert_eq!(priors.iter().sum::<u32>(), PPM_SCALE);

        let hypotheses: Vec<VoiHypothesis> = (0..num_h)
            .map(|i| VoiHypothesis {
                hypothesis_id: format!("h:case{case_idx}:w{i}"),
                epistemic_state: KnowledgeState::Estimated,
                prior_ppm: priors[i],
                protected_high_loss: i == num_h - 1,
                shared_failure_domains: BTreeSet::from([format!("dom:h{i}")]),
            })
            .collect();

        let mut oracle_losses: Vec<Vec<u64>> = Vec::new();
        let actions: Vec<VoiAction> = (0..num_a)
            .map(|a| {
                let row: Vec<u64> = (0..num_h).map(|_| 1_000 + (next_u64() % 200_000)).collect();
                oracle_losses.push(row.clone());
                let loss_map = hypotheses
                    .iter()
                    .zip(row)
                    .map(|(h, l)| (h.hypothesis_id.clone(), l))
                    .collect();
                VoiAction {
                    action_id: format!("act:case{case_idx}:a{a}"),
                    loss_micro_by_hypothesis: loss_map,
                    hard_clamps: Vec::new(),
                }
            })
            .collect();

        // Generate normalized likelihood columns per hypothesis.
        let mut like_cols: Vec<Vec<u32>> = Vec::new();
        for _ in 0..num_h {
            let weights: Vec<u32> = (0..num_o).map(|_| 1 + (next_u64() % 100) as u32).collect();
            let wsum: u64 = weights.iter().map(|&w| u64::from(w)).sum();
            let mut col: Vec<u32> = weights
                .iter()
                .map(|&w| ((u64::from(w) * u64::from(PPM_SCALE)) / wsum) as u32)
                .collect();
            let csum: u32 = col.iter().sum();
            col[0] += PPM_SCALE - csum;
            like_cols.push(col);
        }
        let mut likelihood_rows_oracle: Vec<Vec<u32>> = vec![vec![0; num_h]; num_o];
        let mut likelihood_ppm: BTreeMap<String, BTreeMap<String, u32>> = BTreeMap::new();
        for o in 0..num_o {
            let mut row = BTreeMap::new();
            for h in 0..num_h {
                let v = like_cols[h][o];
                likelihood_rows_oracle[o][h] = v;
                row.insert(hypotheses[h].hypothesis_id.clone(), v);
            }
            likelihood_ppm.insert(format!("out:o{o}"), row);
        }

        let probe = VoiProbe {
            probe_id: format!("probe:case{case_idx}"),
            discriminator_id: format!("disc:case{case_idx}"),
            cost: budget(50, 50)?,
            cost_loss_equivalent_micro: 1_000,
            likelihood_ppm,
            shared_failure_domains: BTreeSet::from(["dom:probe-independent".to_owned()]),
            hard_clamps: Vec::new(),
        };

        let mut req = base_request()?;
        req.hypotheses = hypotheses;
        req.actions = actions;
        req.probes = vec![probe];
        req.stop_policy.max_protected_world_loss_micro = u64::MAX;

        let dec = schedule_voi(&req)?;
        let (oracle_r0, oracle_evoi) =
            brute_force_evoi_ppm2(&priors, &oracle_losses, &likelihood_rows_oracle);
        assert_eq!(dec.current_bayes_risk_ppm, Some(oracle_r0));
        assert_eq!(dec.evaluated_probes[0].evoi_ppm2, oracle_evoi);
        assert!(dec.evaluated_probes[0].evoi_ppm2 <= oracle_r0 * u128::from(PPM_SCALE));
    }
    Ok(())
}

#[test]
fn permutation_invariance_shared_domain_discount_and_compromised_domain_refusal() -> TestResult {
    let req1 = base_request()?;
    let dec1 = schedule_voi(&req1)?;

    // Reverse every input vector: decision and canonical digest MUST be bit-identical!
    let mut req2 = req1.clone();
    req2.hypotheses.reverse();
    req2.actions.reverse();
    req2.probes.reverse();
    let dec2 = schedule_voi(&req2)?;
    assert_eq!(dec1, dec2);
    assert_eq!(dec1.decision_digest, dec2.decision_digest);

    // Move strong probe onto already-seen failure domain `camera:front`:
    // conservative 50% shared-domain discount strictly reduces its EVOI!
    let mut shared_req = req1.clone();
    shared_req.probes[1].shared_failure_domains = BTreeSet::from(["camera:front".to_owned()]);
    let shared_dec = schedule_voi(&shared_req)?;
    let orig_strong = dec1
        .evaluated_probes
        .iter()
        .find(|p| p.probe_id == "probe:side_camera_corroborate")
        .ok_or("missing orig probe")?;
    let disc_strong = shared_dec
        .evaluated_probes
        .iter()
        .find(|p| p.probe_id == "probe:side_camera_corroborate")
        .ok_or("missing discounted probe")?;
    assert!(disc_strong.shared_domain_discounted);
    assert!(disc_strong.evoi_ppm2 < orig_strong.evoi_ppm2);
    record_case("shared", &shared_req, &shared_dec)?;

    // Mark `camera:side` as compromised -> probe MUST be rejected fail-closed as
    // CompromisedFailureDomain, falling back to safe `ActNow` (`act:soft_verify`)!
    let mut comp_req = req1.clone();
    comp_req
        .compromised_failure_domains
        .insert("camera:side".to_owned());
    let comp_dec = schedule_voi(&comp_req)?;
    let comp_probe = comp_dec
        .evaluated_probes
        .iter()
        .find(|p| p.probe_id == "probe:side_camera_corroborate")
        .ok_or("missing compromised probe")?;
    assert_eq!(
        comp_probe.disposition,
        ProbeDisposition::CompromisedFailureDomain
    );
    assert_eq!(comp_probe.evoi_micro, 0);
    record_case("compromised", &comp_req, &comp_dec)?;
    assert_eq!(
        comp_dec.recommendation,
        VoiRecommendation::ActNow {
            action_id: "act:soft_verify".to_owned(),
            expected_loss_micro: 165_000,
            protected_world_max_loss_micro: 250_000,
        }
    );
    Ok(())
}

#[test]
fn budget_exhaustion_stop_rules_stale_anchor_and_malformed_fault_matrix() -> TestResult {
    // 1. Over-budget probe -> rejected as OverBudget, falls back to ActNow.
    let mut over_budget = base_request()?;
    over_budget.remaining_budget = budget(50, 50)?;
    let ob_dec = schedule_voi(&over_budget)?;
    let ob_probe = ob_dec
        .evaluated_probes
        .iter()
        .find(|p| p.probe_id == "probe:side_camera_corroborate")
        .ok_or("missing ob probe")?;
    assert_eq!(ob_probe.disposition, ProbeDisposition::OverBudget);
    record_case("over_budget", &over_budget, &ob_dec)?;
    assert!(matches!(
        ob_dec.recommendation,
        VoiRecommendation::ActNow { .. }
    ));

    // 2. Max probes already executed + expected loss above act ceiling -> WaitOrWatch, then
    //    StopAndEscalate when wait/watch is disabled.
    let mut stop_req = base_request()?;
    stop_req.stop_policy.probes_executed = stop_req.stop_policy.max_probes;
    stop_req.stop_policy.max_act_expected_loss_micro = 50_000;
    let wait_dec = schedule_voi(&stop_req)?;
    record_case("wait", &stop_req, &wait_dec)?;
    assert!(matches!(
        wait_dec.recommendation,
        VoiRecommendation::WaitOrWatch { .. }
    ));
    stop_req.stop_policy.allow_wait_or_watch = false;
    let esc_dec = schedule_voi(&stop_req)?;
    record_case("escalate", &stop_req, &esc_dec)?;
    assert!(matches!(
        esc_dec.recommendation,
        VoiRecommendation::StopAndEscalate { .. }
    ));

    // 3. All actions hard-clamped -> StopAndEscalate with all clamped actions & protected worlds retained.
    let mut all_clamped = base_request()?;
    for a in &mut all_clamped.actions {
        a.hard_clamps.push(HardClampViolation {
            kind: HardClampKind::Privacy,
            rule_id: "CLAMP-PRIVACY-PAUSE-001".to_owned(),
            reason: "privacy pause active".to_owned(),
        });
    }
    let ac_dec = schedule_voi(&all_clamped)?;
    assert!(ac_dec.admissible_actions.is_empty());
    assert_eq!(ac_dec.clamped_actions.len(), 3);
    assert_eq!(
        ac_dec.protected_worlds_retained,
        vec!["h:covert_intruder".to_owned()]
    );
    assert!(matches!(
        ac_dec.recommendation,
        VoiRecommendation::StopAndEscalate { .. }
    ));

    // 4. Stale anchor & expired deadline -> AbstainStaleOrExpired (never optimize stale truth!).
    let mut stale = base_request()?;
    stale.now_ns = TimestampNs(stale.anchor_valid_until_ns.0 + 1);
    let stale_dec = schedule_voi(&stale)?;
    assert_eq!(
        stale_dec.recommendation,
        VoiRecommendation::AbstainStaleOrExpired {
            reason: "anchor_stale_resnapshot_required"
        }
    );
    assert_eq!(stale_dec.current_bayes_risk_micro, None);
    record_case("stale", &stale, &stale_dec)?;

    let mut expired = base_request()?;
    expired.now_ns = TimestampNs(expired.decision_deadline_ns.0 + 1);
    let exp_dec = schedule_voi(&expired)?;
    assert_eq!(
        exp_dec.recommendation,
        VoiRecommendation::AbstainStaleOrExpired {
            reason: "decision_deadline_expired"
        }
    );

    // 5. Fail-closed validation errors: unnormalized prior, incomplete loss matrix, unnormalized likelihood.
    let mut bad_prior = base_request()?;
    bad_prior.hypotheses[0].prior_ppm -= 1;
    assert!(matches!(
        schedule_voi(&bad_prior),
        Err(VoiSchedulerError::UnnormalizedPrior {
            actual_sum_ppm: 999_999
        })
    ));

    let mut bad_loss = base_request()?;
    bad_loss.actions[0]
        .loss_micro_by_hypothesis
        .remove("h:wildlife");
    assert!(matches!(
        schedule_voi(&bad_loss),
        Err(VoiSchedulerError::IncompleteLossMatrix { .. })
    ));

    let mut bad_like = base_request()?;
    if let Some(row) = bad_like.probes[1]
        .likelihood_ppm
        .get_mut("out:benign_clear")
    {
        row.insert("h:wildlife".to_owned(), 949_999);
    }
    assert!(matches!(
        schedule_voi(&bad_like),
        Err(VoiSchedulerError::UnnormalizedLikelihood { .. })
    ));
    Ok(())
}
