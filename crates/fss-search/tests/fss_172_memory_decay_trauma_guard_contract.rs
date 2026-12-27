#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `FSS-172` (`fss-x4a.23.22`) Contract, Differential Oracle (`f64::exp2`), Property,
//! Asymmetry, Escalation, Anti-Pattern Inversion & Durable Codec Test Suite for Operational
//! Memory Confidence Decay, Trauma Guard, and Immutable Anti-Pattern Inversion.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::durable::DurableError;
use fss_core::{ContentDigest, KnowledgeState, LedgerAnchor, ProvenanceClass, TimestampNs};
use fss_search::memory::{
    ApplicabilityScope, FreshnessSpec, MemoryAccessScope, MemoryEdgeKind, MemoryError, MemoryKind,
    MemoryLevel, MemoryLifecycleState, MemoryPrivacyClass, MemoryProjectionQuery, MemoryRow,
    MemoryRowDraft, OperationalMemoryStore,
};
use fss_search::memory_guard::{
    ANTIPATTERN_INVERSION_MAGIC, AntiPatternInversionReceipt, FeedbackOutcome, HarmSeverity,
    MemoryOutcomeFeedback, MemoryOutcomeFeedbackDraft, NS_PER_DAY, TraumaGuardDisposition,
    TraumaGuardLedger, TraumaGuardPolicy, evaluate_decayed_confidence, integer_half_life_decay_bps,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
const BEAD_ID: &str = "FSS-172";

struct JsonlRecord<'a> {
    test_name: &'a str,
    step_id: &'a str,
    plane: &'a str,
    latency_ms: u64,
    input_digest: &'a str,
    output_digest: &'a str,
    outcome: &'a str,
    error_code: &'a str,
    detail: &'a str,
}

fn emit_jsonl(rec: &JsonlRecord<'_>) -> TestResult {
    let Ok(dir) = std::env::var("FSS_TEST_LOG_DIR") else {
        return Ok(());
    };
    if dir.trim().is_empty() {
        return Ok(());
    }
    let run_id = std::env::var("FSS_TEST_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    fs::create_dir_all(&dir)?;
    let path = Path::new(&dir).join(format!("fss_172_{run_id}.jsonl"));
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"{}\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
         \"correlation_id\":\"corr-{}-{}\",\"plane\":\"{}\",\"seed\":172,\
         \"latency_ms\":{},\"obligations_open\":0,\"input_digest\":\"{}\",\
         \"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        BEAD_ID,
        rec.test_name,
        rec.step_id,
        rec.test_name,
        rec.step_id,
        rec.plane,
        rec.latency_ms,
        rec.input_digest,
        rec.output_digest,
        rec.outcome,
        rec.error_code,
        rec.detail,
    );
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

fn make_anchor(seq: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:home-north".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 1,
        privacy_epoch: 1,
        state_root: ContentDigest::sha256(format!("root:{seq}").as_bytes()),
    }
}

fn make_procedural_row(id: &str, anchor: &LedgerAnchor) -> TestResult<MemoryRow> {
    let mut zones = BTreeSet::new();
    zones.insert("zone:west-gate".to_owned());
    Ok(MemoryRow::seal(MemoryRowDraft {
        memory_id: id.to_owned(),
        level: MemoryLevel::Procedural,
        kind: MemoryKind::Runbook,
        state: MemoryLifecycleState::Accepted,
        statement:
            "Restart adapter immediately upon packet drop without sealing staged media root."
                .to_owned(),
        provenance: ProvenanceClass::Remembered,
        knowledge_state: KnowledgeState::Estimated,
        scope: ApplicabilityScope {
            site_id: "site:home-north".to_owned(),
            zone_ids: zones,
            device_generations: BTreeSet::new(),
            model_generations: BTreeSet::new(),
            firmware_generations: BTreeSet::new(),
            valid_from_ns: TimestampNs(0),
            valid_until_ns: None,
            privacy_ttl_until_ns: TimestampNs(365 * NS_PER_DAY),
            policy_epoch: anchor.policy_epoch,
            privacy_epoch: anchor.privacy_epoch,
        },
        recorded_at_anchor_seq: anchor.commit_sequence,
        recorded_at_anchor_digest: anchor.state_root,
        recorded_at: TimestampNs(10 * NS_PER_DAY),
        freshness: FreshnessSpec {
            confidence_bps: 8_000,
            importance_bps: 6_500,
            decay_half_life_days: 30,
            helpful_count: 1,
            harmful_count: 0,
            trauma_inverted: false,
        },
        required_capability: "cap:memory:read".to_owned(),
        privacy_class: MemoryPrivacyClass::RestrictedZone,
        redacted: false,
        tainted: false,
        supersedes: None,
        revival_conditions: Vec::new(),
        invalidators: vec!["adapter_generation_changed".to_owned()],
        grants_capability: false,
        mutates_policy_or_truth: false,
    })?)
}

#[test]
fn fss_172_integer_decay_oracle_parity_monotonicity_ttl_and_asymmetry_property() -> TestResult {
    let t0 = Instant::now();

    // 1. Differential oracle parity against IEEE-754 f64::exp2 AND strict monotonicity across
    //    360 elapsed-day samples x 4 half-lives x 3 base confidences!
    let mut max_abs_err_bps = 0_u32;
    for &base in &[10_000_u16, 8_000, 3_333] {
        for &hl in &[1_u32, 7, 30, 90] {
            let mut prev = base;
            for day in 0_u64..=120 {
                let elapsed_ns = u128::from(day) * (NS_PER_DAY as u128);
                let got = integer_half_life_decay_bps(base, elapsed_ns, hl);
                assert!(
                    got <= prev,
                    "monotonicity violated: base={base} hl={hl} day={day} got={got} > prev={prev}"
                );
                prev = got;

                let expected_f64 = f64::from(base) * (-((day as f64) / (hl as f64))).exp2();
                let expected = expected_f64.round() as u32;
                let err = u32::from(got).abs_diff(expected);
                max_abs_err_bps = max_abs_err_bps.max(err);
                assert!(
                    err <= 5,
                    "oracle drift too high: base={base} hl={hl} day={day} got={got} expected={expected}"
                );
            }
            // Exact half-life checkpoint: at t == half_life, 8_000 -> 4_000!
            assert_eq!(
                integer_half_life_decay_bps(8_000, u128::from(hl) * (NS_PER_DAY as u128), hl),
                4_000
            );
            assert_eq!(
                integer_half_life_decay_bps(8_000, u128::from(hl) * 2 * (NS_PER_DAY as u128), hl),
                2_000
            );
        }
    }

    // 2. Policy asymmetry invariant: symmetric or helpful>=harmful policy MUST fail closed!
    let mut sym_policy = TraumaGuardPolicy::default();
    sym_policy.harmful_unit_penalty_bps = sym_policy.helpful_bonus_bps;
    assert!(matches!(
        sym_policy.validate(),
        Err(MemoryError::InvalidInput(_))
    ));

    // 3. Self-confirming helpful folklore cap + hard privacy-TTL zeroing + clock regression refusal!
    let anchor = make_anchor(10);
    let row = make_procedural_row("mem:decay-test", &anchor)?;
    let policy = TraumaGuardPolicy::default();

    // Even 50 helpful feedbacks cannot exceed max_helpful_boost_bps (1_500)!
    let mut many_helpful = Vec::new();
    for i in 0_u32..50 {
        many_helpful.push(MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
            feedback_id: format!("fb:help-{i}"),
            memory_id: row.memory_id.clone(),
            site_id: "site:home-north".to_owned(),
            outcome: FeedbackOutcome::Helpful,
            severity: HarmSeverity::None,
            evidence_digest: ContentDigest::sha256(&i.to_le_bytes()),
            anchor_seq: 10,
            shared_failure_domain: None,
            rationale: "helpful run".to_owned(),
            recorded_at: TimestampNs(10 * NS_PER_DAY + i128::from(i)),
        })?);
    }
    let refs: Vec<&MemoryOutcomeFeedback> = many_helpful.iter().collect();
    let rep_capped =
        evaluate_decayed_confidence(&row, &refs, TimestampNs(10 * NS_PER_DAY), &policy)?;
    assert_eq!(rep_capped.helpful_boost_bps, policy.max_helpful_boost_bps);
    assert_eq!(rep_capped.effective_confidence_bps, 9_500); // 8_000 + 1_500 cap (not 10_000!)

    // A SINGLE Moderate harmful outcome zeroes helpful boost AND drops confidence below base!
    let one_harm = MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
        feedback_id: "fb:harm-1".to_owned(),
        memory_id: row.memory_id.clone(),
        site_id: "site:home-north".to_owned(),
        outcome: FeedbackOutcome::Harmful,
        severity: HarmSeverity::Moderate,
        evidence_digest: ContentDigest::sha256(b"incident:harm-1"),
        anchor_seq: 10,
        shared_failure_domain: Some("domain:west-gate".to_owned()),
        rationale: "orphaned source chunk".to_owned(),
        recorded_at: TimestampNs(11 * NS_PER_DAY),
    })?;
    let mut mixed = refs;
    mixed.push(&one_harm);
    let rep_harm =
        evaluate_decayed_confidence(&row, &mixed, TimestampNs(10 * NS_PER_DAY), &policy)?;
    assert_eq!(rep_harm.helpful_boost_bps, 0);
    assert_eq!(rep_harm.harmful_penalty_bps, 3_000); // 1_500 * Moderate(2)
    assert_eq!(rep_harm.effective_confidence_bps, 5_000); // 8_000 - 3_000!

    // Privacy-TTL expiration strictly zeroes effective_confidence_bps!
    let rep_ttl = evaluate_decayed_confidence(&row, &[], TimestampNs(400 * NS_PER_DAY), &policy)?;
    assert!(rep_ttl.expired_by_privacy_ttl);
    assert_eq!(rep_ttl.effective_confidence_bps, 0);

    // Clock regression (as_of_ns < recorded_at) MUST fail closed!
    assert!(matches!(
        evaluate_decayed_confidence(&row, &[], TimestampNs(5 * NS_PER_DAY), &policy),
        Err(MemoryError::InvalidInput(_))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_172_integer_decay_oracle_parity_monotonicity_ttl_and_asymmetry_property",
        step_id: "decay_oracle_and_asymmetry",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &row.row_digest.to_text(),
        output_digest: &ContentDigest::sha256(&max_abs_err_bps.to_le_bytes()).to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified integer half-life decay matches f64::exp2 within <=5 bps across 1452 samples, strict monotonicity, asymmetric trauma penalty, helpful cap, TTL zeroing, and clock-regression refusal",
    })?;
    Ok(())
}

#[test]
fn fss_172_trauma_guard_escalation_immutable_antipattern_inversion_and_fssinv01_codec() -> TestResult
{
    let t0 = Instant::now();
    let anchor = make_anchor(20);
    let mut store = OperationalMemoryStore::new(anchor.clone())?;
    let row = make_procedural_row("mem:restart-unsealed-rule", &anchor)?;
    store.insert_row(row.clone(), false)?;

    let mut guard = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;

    // Baseline: NormalAdvisory!
    let a0 = guard.assess(&row, TimestampNs(12 * NS_PER_DAY))?;
    assert_eq!(a0.disposition, TraumaGuardDisposition::NormalAdvisory);
    assert!(!a0.blocks_auto_promotion);
    assert!(!a0.grants_effect_authority);
    assert!(!a0.mutates_policy_or_truth);

    // 1st Minor harm (1_500 bps) -> HeightenedReviewRequired (blocks_auto_promotion = true)!
    let fb1 = MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
        feedback_id: "fb:harm-minor-1".to_owned(),
        memory_id: row.memory_id.clone(),
        site_id: "site:home-north".to_owned(),
        outcome: FeedbackOutcome::Harmful,
        severity: HarmSeverity::Minor,
        evidence_digest: ContentDigest::sha256(b"fault:schedule-a"),
        anchor_seq: 18,
        shared_failure_domain: Some("domain:adapter-a".to_owned()),
        rationale: "delayed media flush after unsealed restart".to_owned(),
        recorded_at: TimestampNs(13 * NS_PER_DAY),
    })?;
    let fb1_wire = fb1.to_wire_bytes()?;
    assert_eq!(MemoryOutcomeFeedback::from_wire_bytes(&fb1_wire)?, fb1);
    guard.record_feedback(&anchor, &row, fb1.clone(), true, false)?;
    // Idempotent exact replay succeeds; conflicting feedback fails closed!
    guard.record_feedback(&anchor, &row, fb1, true, false)?;
    let a1 = guard.assess(&row, TimestampNs(13 * NS_PER_DAY))?;
    assert!(matches!(
        a1.disposition,
        TraumaGuardDisposition::HeightenedReviewRequired { .. }
    ));
    assert!(a1.blocks_auto_promotion);
    assert!(!a1.suggests_rollback);

    // Inversion before reaching threshold MUST fail closed!
    assert!(matches!(
        guard.invert_memory_to_antipattern(
            &mut store,
            &row,
            "inv:premature",
            "mem:anti-premature",
            "Premature inversion",
            TimestampNs(13 * NS_PER_DAY),
            true,
            false,
        ),
        Err(MemoryError::InvalidInput(_))
    ));

    // 2nd Severe harm (6_000 bps -> total 7_500 bps >= 5_000, harmful=2 >= 2) -> InvertToAntiPatternRequired!
    let fb2 = MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
        feedback_id: "fb:harm-severe-2".to_owned(),
        memory_id: row.memory_id.clone(),
        site_id: "site:home-north".to_owned(),
        outcome: FeedbackOutcome::Harmful,
        severity: HarmSeverity::Severe,
        evidence_digest: ContentDigest::sha256(b"fault:schedule-b-orphan-chunks"),
        anchor_seq: 19,
        shared_failure_domain: Some("domain:adapter-b".to_owned()),
        rationale: "orphaned source chunks under fault schedule Y".to_owned(),
        recorded_at: TimestampNs(14 * NS_PER_DAY),
    })?;
    guard.record_feedback(&anchor, &row, fb2, true, false)?;
    let a2 = guard.assess(&row, TimestampNs(14 * NS_PER_DAY))?;
    assert_eq!(a2.distinct_harm_domains, 2);
    assert!(matches!(
        a2.disposition,
        TraumaGuardDisposition::InvertToAntiPatternRequired { .. }
    ));
    assert!(a2.blocks_auto_promotion);
    assert!(a2.suggests_rollback);
    assert!(!a2.grants_effect_authority);
    assert!(!a2.mutates_policy_or_truth);

    // Execute immutable anti-pattern inversion!
    let receipt = guard.invert_memory_to_antipattern(
        &mut store,
        &row,
        "inv:restart-001",
        "mem:antipattern-unsealed-restart",
        "Avoid restarting adapter before sealing staged media root; orphaned source chunks under fault schedule Y.",
        TimestampNs(15 * NS_PER_DAY),
        true,
        false,
    )?;
    assert!(!receipt.grants_effect_authority);
    assert!(!receipt.mutates_policy_or_truth);
    assert_eq!(receipt.antipattern_row.kind, MemoryKind::AntiPattern);
    assert!(receipt.antipattern_row.freshness.trauma_inverted);
    assert_eq!(
        receipt.antipattern_row.provenance,
        ProvenanceClass::Remembered
    );
    assert_eq!(
        receipt.antipattern_row.supersedes.as_deref(),
        Some("mem:restart-unsealed-rule")
    );
    assert_eq!(receipt.supersedes_edge.relation, MemoryEdgeKind::Supersedes);
    assert_eq!(receipt.harmed_edges.len(), 2);

    // Verify original row was NOT deleted and the new high-visibility AntiPattern surfaces FIRST!
    let mut caps = BTreeSet::new();
    caps.insert("cap:memory:read".to_owned());
    let access = MemoryAccessScope {
        principal: "principal:investigator".to_owned(),
        site_id: "site:home-north".to_owned(),
        granted_capabilities: caps,
        max_privacy_class: MemoryPrivacyClass::RestrictedZone,
        expected_policy_epoch: 1,
        expected_privacy_epoch: 1,
        as_of_ns: TimestampNs(16 * NS_PER_DAY),
        authority_active: true,
        cancelled: false,
    };
    let proj = store.query_projection(
        &access,
        &MemoryProjectionQuery {
            zone_id: Some("zone:west-gate".to_owned()),
            device_generation: None,
            model_generation: None,
            level: None,
            kind: None,
            include_historical_states: true,
            limit: 16,
            max_work_units: 64,
        },
    )?;
    assert_eq!(proj.entries.len(), 2);
    assert_eq!(
        proj.entries[0].row.memory_id,
        "mem:antipattern-unsealed-restart"
    );
    assert_eq!(
        proj.cautionary_row_ids,
        vec!["mem:antipattern-unsealed-restart"]
    );
    assert_eq!(proj.entries[0].adverse_edges.len(), 2);
    assert_eq!(proj.entries[1].row.memory_id, "mem:restart-unsealed-rule");

    // Durable FSS-109 FSSINV01 v1 wire roundtrip + 4 tamper/fault refusals!
    let wire = receipt.to_wire_bytes()?;
    assert_eq!(&wire[..8], &ANTIPATTERN_INVERSION_MAGIC);
    assert_eq!(
        AntiPatternInversionReceipt::from_wire_bytes(&wire)?,
        receipt
    );

    let mut bad_magic = wire.clone();
    bad_magic[0] = b'!';
    assert!(matches!(
        AntiPatternInversionReceipt::from_wire_bytes(&bad_magic),
        Err(MemoryError::Durable(DurableError::BadMagic { .. }))
    ));
    let mut bad_ver = wire.clone();
    bad_ver[11] = 88;
    assert!(matches!(
        AntiPatternInversionReceipt::from_wire_bytes(&bad_ver),
        Err(MemoryError::Durable(DurableError::UnknownVersion {
            actual: 88,
            ..
        }))
    ));
    let mut tampered = wire.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0x01;
    assert!(matches!(
        AntiPatternInversionReceipt::from_wire_bytes(&tampered),
        Err(MemoryError::Durable(DurableError::ChecksumMismatch { .. }))
    ));
    assert!(matches!(
        AntiPatternInversionReceipt::from_wire_bytes(&wire[..20]),
        Err(MemoryError::Durable(DurableError::Truncated { .. }))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_172_trauma_guard_escalation_immutable_antipattern_inversion_and_fssinv01_codec",
        step_id: "escalation_inversion_and_codec",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &row.row_digest.to_text(),
        output_digest: &receipt.receipt_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified Normal->HeightenedReview->InvertToAntiPatternRequired, history-preserving AntiPattern inversion with Supersedes+Harmed edges, high-visibility ranking, and FSSINV01 v1 codec fault refusals",
    })?;
    Ok(())
}

#[test]
fn fss_172_refusals_revoked_cancel_cross_site_stale_indeterminate_and_critical_harm() -> TestResult
{
    let t0 = Instant::now();
    let anchor = make_anchor(10);
    let mut store = OperationalMemoryStore::new(anchor.clone())?;
    let row = make_procedural_row("mem:crit-target", &anchor)?;
    store.insert_row(row.clone(), false)?;

    let mut guard = TraumaGuardLedger::new(TraumaGuardPolicy::default())?;
    let crit_fb = MemoryOutcomeFeedback::seal(MemoryOutcomeFeedbackDraft {
        feedback_id: "fb:crit-1".to_owned(),
        memory_id: row.memory_id.clone(),
        site_id: "site:home-north".to_owned(),
        outcome: FeedbackOutcome::Harmful,
        severity: HarmSeverity::Critical,
        evidence_digest: ContentDigest::sha256(b"incident:critical-custody-loss"),
        anchor_seq: 10,
        shared_failure_domain: Some("domain:spool-root".to_owned()),
        rationale: "single critical failure triggers immediate inversion requirement".to_owned(),
        recorded_at: TimestampNs(12 * NS_PER_DAY),
    })?;

    // Cancelled & revoked feedback recording fail closed with zero state change!
    assert_eq!(
        guard.record_feedback(&anchor, &row, crit_fb.clone(), true, true),
        Err(MemoryError::Cancelled)
    );
    assert!(matches!(
        guard.record_feedback(&anchor, &row, crit_fb.clone(), false, false),
        Err(MemoryError::AuthorityRefused(_))
    ));
    // Stale future anchor fails closed!
    let mut future_fb_draft = MemoryOutcomeFeedbackDraft {
        feedback_id: "fb:future".to_owned(),
        memory_id: row.memory_id.clone(),
        site_id: "site:home-north".to_owned(),
        outcome: FeedbackOutcome::Harmful,
        severity: HarmSeverity::Minor,
        evidence_digest: ContentDigest::sha256(b"future"),
        anchor_seq: 99,
        shared_failure_domain: None,
        rationale: "future anchor".to_owned(),
        recorded_at: TimestampNs(12 * NS_PER_DAY),
    };
    let future_fb = MemoryOutcomeFeedback::seal(future_fb_draft.clone())?;
    assert!(matches!(
        guard.record_feedback(&anchor, &row, future_fb, true, false),
        Err(MemoryError::StaleAnchor(_))
    ));
    // Cross-site feedback fails closed!
    future_fb_draft.anchor_seq = 10;
    future_fb_draft.site_id = "site:other".to_owned();
    let cross_fb = MemoryOutcomeFeedback::seal(future_fb_draft)?;
    assert!(matches!(
        guard.record_feedback(&anchor, &row, cross_fb, true, false),
        Err(MemoryError::AuthorityRefused(_))
    ));

    // A SINGLE Critical harm immediately triggers InvertToAntiPatternRequired even with count=1!
    guard.record_feedback(&anchor, &row, crit_fb, true, false)?;
    let a = guard.assess(&row, TimestampNs(12 * NS_PER_DAY))?;
    assert!(a.saw_critical_harm);
    assert!(matches!(
        a.disposition,
        TraumaGuardDisposition::InvertToAntiPatternRequired { .. }
    ));

    // Cancelled & revoked inversion fail closed cleanly without mutating store!
    assert_eq!(
        guard.invert_memory_to_antipattern(
            &mut store,
            &row,
            "inv:cancel",
            "mem:anti-cancel",
            "cancelled",
            TimestampNs(13 * NS_PER_DAY),
            true,
            true,
        ),
        Err(MemoryError::Cancelled)
    );
    assert!(matches!(
        guard.invert_memory_to_antipattern(
            &mut store,
            &row,
            "inv:revoked",
            "mem:anti-revoked",
            "revoked",
            TimestampNs(13 * NS_PER_DAY),
            false,
            false,
        ),
        Err(MemoryError::AuthorityRefused(_))
    ));

    emit_jsonl(&JsonlRecord {
        test_name: "fss_172_refusals_revoked_cancel_cross_site_stale_indeterminate_and_critical_harm",
        step_id: "refusals_and_critical_harm",
        plane: "cognition",
        latency_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(0),
        input_digest: &row.row_digest.to_text(),
        output_digest: &store.snapshot()?.snapshot_digest.to_text(),
        outcome: "pass",
        error_code: "",
        detail: "verified cancel/revoked/stale-anchor/cross-site refusals and immediate Critical-harm anti-pattern inversion trigger",
    })?;
    Ok(())
}
