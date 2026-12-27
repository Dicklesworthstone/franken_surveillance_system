#![forbid(unsafe_code)]
//! Integration & adversarial mutation contract for `RC-46` / `RC-T39` (`GOAL-010`):
//! - Parses live `registries/SLOS.md` (28 active + 1 inactive `SLO-PRIVACY-001` tombstone),
//!   `architecture/operation_cost_registry.toml` (41 ops = 22 direct proof files verified on disk +
//!   19 `drift:*` tracked references), and `architecture/release_qualification.json` (16 lanes).
//! - Verifies the exact 9 reverse-link entries split into 7 intentional asymmetries vs 2 tracked
//!   missing operational cost links (`SLO-QUERY-001`, `SLO-AGENT-RESUME-001`).
//! - Executes ALL adversarial mutations WITH RECOMPUTED DIGESTS/IDENTIFIERS so any checker relying
//!   only on checksums would fail:
//!   1. Relabel modeled time as wall time -> REFUSED (`ERR-SLO-ACCT-CLOCK-CLASS-MISMATCH-001`)
//!   2. Remove a timeout sample -> REFUSED (`ERR-SLO-ACCT-SAMPLE-COUNT-DRIFT-001`)
//!   3. Substitute host identity -> REFUSED (`ERR-SLO-ACCT-HOST-SUBSTITUTION-001`)
//!   4. Reverse a clock interval -> REFUSED (`ERR-SLO-ACCT-REVERSED-CLOCK-001`)
//!   5. Missing/zero denominator -> REFUSED (`ERR-SLO-ACCT-MISSING-DENOMINATOR-001`)
//!   6. Tombstoned `SLO-PRIVACY-001` measurement -> REFUSED (`ERR-SLO-ACCT-TOMBSTONE-SLO-001`)
//!   7. Unresolved or drift-as-direct cost ref -> REFUSED (`ERR-SLO-ACCT-UNRESOLVED-COST-001`)
//!   8. Zero-error sample claiming zero underlying rate -> REFUSED (`ERR-SLO-ACCT-ZERO-RATE-FALLACY-001`)
//!   9. Frame-level repetitions pooled as independent sites -> REFUSED (`ERR-SLO-ACCT-SITE-POOLING-FALLACY-001`)
//!  10. Cold/warm tails collapsed -> REFUSED (`ERR-SLO-ACCT-COLD-WARM-POOLED-001`)
//!  11. Insufficient exposure claiming qualified pass -> REFUSED (`ERR-SLO-ACCT-INSUFFICIENT-EXPOSURE-001`)
//!  12. Missing qualification lane accounting -> REFUSED (`ERR-SLO-ACCT-INCOMPLETE-LANES-001`)
//! - Executes nominal replay across all 4 evidence classes (modeled oracle, observed process wall
//!   with separated cold & warm tails + negative/cancelled/timeout/unknown/budget-limited samples,
//!   paired authorized properties with blind time & honest `insufficient_exposure_declared`, and
//!   all 16 lanes accounted) plus on-disk `FSAC` v1/v2 migration & checked rollback!

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::{ContentDigest, TimestampNs};
use fss_qual_sim::slo_accounting_001::{
    ApprovedMeasurementBoundary, ClockSource, CostProofResolution, EXPECTED_ACTIVE_SLO_COUNT,
    EXPECTED_COST_OPERATION_COUNT, EXPECTED_DIRECT_PROOF_COUNT, EXPECTED_DRIFT_PROOF_COUNT,
    EXPECTED_QUALIFICATION_LANE_COUNT, EvidenceClass, INTENTIONAL_ASYMMETRY_SLOS,
    LaneAccountingEntry, MISSING_COST_LINK_SLOS, PropertyExposureSummary, ReverseLinkStatus,
    SLO_ACCOUNTING_GOAL_ID, SLO_ACCOUNTING_VERSION_1, SLO_ACCOUNTING_VERSION_2, SloAccountingError,
    SloAccountingWireRecord, SloMeasurementReceipt, SloQualificationInventory, TOMBSTONED_SLO_ID,
    TemperatureClass, TrialOutcomeKind, TrialSampleRecord, seal_accounting_verdict_digest,
    verify_slo_measurement_receipt,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SEED: u64 = 39_039;
const SECRET_CANARY: &str = "RC_T39_SECRET_CANARY_NEVER_LEAK_7739";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct OwnedTempDir(PathBuf);
impl OwnedTempDir {
    fn new(label: &str) -> TestResult<Self> {
        for attempt in 0..128_u32 {
            let p = std::env::temp_dir().join(format!(
                "fss-rc-t39-{label}-{}-{attempt}",
                std::process::id()
            ));
            match fs::create_dir(&p) {
                Ok(()) => return Ok(Self(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err("temp dir exhaustion".into())
    }
}
impl Drop for OwnedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[allow(clippy::too_many_arguments)]
fn emit_jsonl_case(
    case: &str,
    source_digest: &str,
    fixture_digest: &str,
    generations: &str,
    expected_disposition: &str,
    observed_disposition: &str,
    wall_time_ms: f64,
    peak_bytes: u64,
    leaked_obligations: u64,
    exit_identity: &str,
    replay_command: &str,
) -> TestResult {
    let Ok(path) = std::env::var("FSS_RC_T39_JSONL") else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Ok(());
    }
    let line = format!(
        "{{\"case\":{},\"seed\":{},\"source_digest\":{},\"fixture_digest\":{},\"generations\":{},\"expected_disposition\":{},\"observed_disposition\":{},\"wall_time_ms\":{:.3},\"peak_bytes\":{},\"leaked_obligations\":{},\"exit_identity\":{},\"replay_command\":{}}}\n",
        json_escape(case),
        SEED,
        json_escape(source_digest),
        json_escape(fixture_digest),
        json_escape(generations),
        json_escape(expected_disposition),
        json_escape(observed_disposition),
        wall_time_ms,
        peak_bytes,
        leaked_obligations,
        json_escape(exit_identity),
        json_escape(replay_command),
    );
    assert!(
        !line.contains(SECRET_CANARY),
        "secret canary leaked into JSONL"
    );
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(line.as_bytes())?;
    Ok(())
}

fn load_live_inventory() -> TestResult<(SloQualificationInventory, String, String)> {
    let root = workspace_root();
    let slos_bytes = fs::read(root.join("registries/SLOS.md"))?;
    let cost_bytes = fs::read(root.join("architecture/operation_cost_registry.toml"))?;
    let qual_bytes = fs::read(root.join("architecture/release_qualification.json"))?;
    let inv = SloQualificationInventory::from_registries(
        &String::from_utf8(slos_bytes.clone())?,
        &String::from_utf8(cost_bytes.clone())?,
        &String::from_utf8(qual_bytes)?,
    )?;
    Ok((
        inv,
        format!("{}", ContentDigest::sha256(&cost_bytes)),
        format!("{}", ContentDigest::sha256(&slos_bytes)),
    ))
}

fn full_16_lane_accounting(inv: &SloQualificationInventory) -> Vec<LaneAccountingEntry> {
    inv.qualification_lanes
        .iter()
        .map(|lane| match lane.as_str() {
            "QL-MACOS-001" | "QL-WINDOWS-001" => LaneAccountingEntry::Unavailable {
                lane_id: lane.clone(),
                reason: "controlled native host unreachable in offline local runner".to_owned(),
            },
            _ => LaneAccountingEntry::Executed {
                lane_id: lane.clone(),
                receipt_digest: ContentDigest::sha256(format!("lane-rcpt:{lane}").as_bytes()),
                status: "passed".to_owned(),
            },
        })
        .collect()
}

fn build_observed_wall_fixture(
    inv: &SloQualificationInventory,
) -> TestResult<(SloMeasurementReceipt, ApprovedMeasurementBoundary)> {
    let workload = ContentDigest::sha256(b"workload:slo-recovery-001-observed-v1");
    let input = ContentDigest::sha256(b"input:slo-recovery-001-fixture-v1");
    let host = "host:local-linux-x86_64-01".to_owned();
    let base: i128 = 1_765_600_000_000_000_000;

    // 8 scheduled trials covering Cold, Warm, NegativeRefused, Cancelled, Timeout, Unknown,
    // BudgetLimited, and ExcludedBlindTime across 2 paired properties!
    let samples = vec![
        TrialSampleRecord {
            trial_index: 1,
            property_id: "prop:alpha".to_owned(),
            temperature: TemperatureClass::Cold,
            outcome: TrialOutcomeKind::Passed,
            started_ns: base,
            finished_ns: base + 12_000_000,
            observed_wall_ms: 12.0,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 4096,
        },
        TrialSampleRecord {
            trial_index: 2,
            property_id: "prop:beta".to_owned(),
            temperature: TemperatureClass::Warm,
            outcome: TrialOutcomeKind::Passed,
            started_ns: base + 20_000_000,
            finished_ns: base + 23_000_000,
            observed_wall_ms: 3.0,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 2048,
        },
        TrialSampleRecord {
            trial_index: 3,
            property_id: "prop:alpha".to_owned(),
            temperature: TemperatureClass::Warm,
            outcome: TrialOutcomeKind::NegativeRefused,
            started_ns: base + 30_000_000,
            finished_ns: base + 31_000_000,
            observed_wall_ms: 1.0,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 512,
        },
        TrialSampleRecord {
            trial_index: 4,
            property_id: "prop:beta".to_owned(),
            temperature: TemperatureClass::Warm,
            outcome: TrialOutcomeKind::Cancelled,
            started_ns: base + 40_000_000,
            finished_ns: base + 41_500_000,
            observed_wall_ms: 1.5,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 256,
        },
        TrialSampleRecord {
            trial_index: 5,
            property_id: "prop:alpha".to_owned(),
            temperature: TemperatureClass::Cold,
            outcome: TrialOutcomeKind::Timeout,
            started_ns: base + 50_000_000,
            finished_ns: base + 150_000_000,
            observed_wall_ms: 100.0,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 1024,
        },
        TrialSampleRecord {
            trial_index: 6,
            property_id: "prop:beta".to_owned(),
            temperature: TemperatureClass::Warm,
            outcome: TrialOutcomeKind::Unknown,
            started_ns: base + 160_000_000,
            finished_ns: base + 162_000_000,
            observed_wall_ms: 2.0,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 128,
        },
        TrialSampleRecord {
            trial_index: 7,
            property_id: "prop:alpha".to_owned(),
            temperature: TemperatureClass::Warm,
            outcome: TrialOutcomeKind::BudgetLimited,
            started_ns: base + 170_000_000,
            finished_ns: base + 171_000_000,
            observed_wall_ms: 1.0,
            modeled_latency_ms: None,
            blind_time_ns: 0,
            cost_bytes: 64,
        },
        TrialSampleRecord {
            trial_index: 8,
            property_id: "prop:beta".to_owned(),
            temperature: TemperatureClass::Warm,
            outcome: TrialOutcomeKind::ExcludedBlindTime,
            started_ns: base + 180_000_000,
            finished_ns: base + 185_000_000,
            observed_wall_ms: 5.0,
            modeled_latency_ms: None,
            blind_time_ns: 5_000_000,
            cost_bytes: 0,
        },
    ];

    let slo_row = inv
        .active_slos
        .get("SLO-RECOVERY-001")
        .ok_or("missing SLO-RECOVERY-001")?;
    let mut receipt = SloMeasurementReceipt {
        slo_id: "SLO-RECOVERY-001".to_owned(),
        cost_op_id: Some("COST-CHECKPOINT-001".to_owned()),
        claims_direct_cost_proof: true,
        evidence_class: EvidenceClass::ObservedProcessWall,
        clock_source: ClockSource::MonotonicHostWall,
        formula_derivation_tag: None,
        declared_scope: slo_row.measurement_surface.clone(),
        host_identity: host.clone(),
        workload_digest: workload,
        input_digest: input,
        scheduled_trials: samples.len() as u64,
        reconciled_cost_samples: samples.len() as u64,
        cold_p95_ms: Some(100.0),
        warm_p95_ms: Some(5.0),
        pooled_cold_warm_tail: false,
        property_exposure: Some(PropertyExposureSummary {
            distinct_authorized_properties: 2,
            claimed_independent_sites: 2,
            observed_property_days: 4.5,
            min_required_property_days: 14.0,
            total_blind_time_ns: 5_000_000,
            error_count: 0,
            denominator: 8,
            upper_confidence_bound_95: PropertyExposureSummary::exact_zero_failure_ucb_95(8),
            insufficient_exposure_declared: true,
            claimed_zero_underlying_rate: false,
        }),
        lane_accounting: full_16_lane_accounting(inv),
        samples,
        claimed_global_achieved: false,
        receipt_digest: ContentDigest::sha256(b"unsealed"),
    };
    receipt.reseal()?;

    let boundary = ApprovedMeasurementBoundary {
        declared_host_identity: host,
        declared_workload_digest: workload,
        declared_input_digest: input,
        original_scheduled_trials: 8,
        raw_observed_timeouts: 1,
        require_cold_warm_separation: true,
    };
    Ok((receipt, boundary))
}

#[test]
fn inventory_28_slos_41_costs_16_lanes_and_reverse_link_audit() -> TestResult {
    let t0 = Instant::now();
    let root = workspace_root();
    let (inv, src_d, fix_d) = load_live_inventory()?;

    assert_eq!(inv.active_slos.len(), EXPECTED_ACTIVE_SLO_COUNT);
    assert_eq!(inv.tombstoned_slos.len(), 1);
    assert!(inv.tombstoned_slos.contains_key(TOMBSTONED_SLO_ID));
    assert_eq!(inv.cost_operations.len(), EXPECTED_COST_OPERATION_COUNT);
    assert_eq!(inv.direct_proof_count, EXPECTED_DIRECT_PROOF_COUNT);
    assert_eq!(inv.drift_proof_count, EXPECTED_DRIFT_PROOF_COUNT);
    assert_eq!(
        inv.qualification_lanes.len(),
        EXPECTED_QUALIFICATION_LANE_COUNT
    );

    // Every one of the 22 direct proof references MUST exist on disk!
    for op in inv.cost_operations.values() {
        if let CostProofResolution::DirectProof { file_path, symbol } = &op.proof_resolution {
            let full = root.join(file_path);
            assert!(
                full.exists(),
                "direct proof file missing for {}: {}",
                op.id,
                file_path
            );
            assert!(
                !symbol.is_empty(),
                "direct proof symbol empty for {}",
                op.id
            );
        }
    }

    // Verify exact 9 reverse-link classification: 7 intentional asymmetries vs 2 missing cost links!
    for sid in INTENTIONAL_ASYMMETRY_SLOS {
        let row = inv.active_slos.get(sid).ok_or(sid)?;
        assert_eq!(row.reverse_link, ReverseLinkStatus::IntentionalAsymmetry);
    }
    for sid in MISSING_COST_LINK_SLOS {
        let row = inv.active_slos.get(sid).ok_or(sid)?;
        assert_eq!(row.reverse_link, ReverseLinkStatus::MissingCostLinkTracked);
    }

    emit_jsonl_case(
        "inventory_28_slos_41_costs_16_lanes_audit",
        &src_d,
        &fix_d,
        "slos=28+1tomb,costs=22direct+19drift,lanes=16,asym=7,missing_cost_links=2",
        "verified",
        "verified",
        t0.elapsed().as_secs_f64() * 1000.0,
        41,
        0,
        "OK",
        "scripts/e2e/rc_t39_contract.sh --working-tree",
    )?;
    Ok(())
}

#[test]
fn recomputed_checksum_adversarial_mutations_and_nominal_evidence_classes() -> TestResult {
    let (inv, src_d, fix_d) = load_live_inventory()?;
    let (nominal, boundary) = build_observed_wall_fixture(&inv)?;

    // -------------------------------------------------------------------------
    // Refusals FIRST — EVERY mutation RECOMPUTES receipt_digest via reseal()!
    // -------------------------------------------------------------------------
    // 1. Relabel modeled time as wall time (recomputed digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.evidence_class = EvidenceClass::ModeledDeterministicOracle;
        m.clock_source = ClockSource::MonotonicHostWall;
        m.formula_derivation_tag = Some("deterministic_warm_query_latency_ms".to_owned());
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("modeled relabeled as wall must fail");
        assert!(matches!(err, SloAccountingError::ClockClassMismatch(_)));
        emit_jsonl_case(
            "mutation_relabel_modeled_as_wall_recomputed_id",
            &src_d,
            &fix_d,
            &format!("goal={SLO_ACCOUNTING_GOAL_ID},resealed=true"),
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 2. Remove a timeout sample (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.samples.retain(|s| s.outcome != TrialOutcomeKind::Timeout);
        m.scheduled_trials = m.samples.len() as u64;
        m.reconciled_cost_samples = m.samples.len() as u64;
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("removed timeout sample must fail");
        assert!(matches!(err, SloAccountingError::SampleCountDrift(_)));
        emit_jsonl_case(
            "mutation_remove_timeout_recomputed_id",
            &src_d,
            &fix_d,
            &format!("goal={SLO_ACCOUNTING_GOAL_ID},resealed=true"),
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 3. Substitute host identity (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.host_identity = "host:substituted-fast-cloud-99".to_owned();
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("substituted host must fail");
        assert!(matches!(err, SloAccountingError::HostSubstitution(_)));
        emit_jsonl_case(
            "mutation_substitute_host_recomputed_id",
            &src_d,
            &fix_d,
            &format!("goal={SLO_ACCOUNTING_GOAL_ID},resealed=true"),
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 4. Reverse a clock interval (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        let tmp = m.samples[0].started_ns;
        m.samples[0].started_ns = m.samples[0].finished_ns;
        m.samples[0].finished_ns = tmp;
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("reversed clock interval must fail");
        assert!(matches!(err, SloAccountingError::ReversedClockInterval(_)));
        emit_jsonl_case(
            "mutation_reverse_clock_interval_recomputed_id",
            &src_d,
            &fix_d,
            &format!("goal={SLO_ACCOUNTING_GOAL_ID},resealed=true"),
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 5. Missing/zero denominator (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.scheduled_trials = 0;
        m.samples.clear();
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("missing denominator must fail");
        assert!(matches!(err, SloAccountingError::MissingDenominator(_)));
        emit_jsonl_case(
            "mutation_missing_denominator_refused",
            &src_d,
            &fix_d,
            &format!("goal={SLO_ACCOUNTING_GOAL_ID},resealed=true"),
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 6. Tombstoned `SLO-PRIVACY-001` stays inactive (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.slo_id = TOMBSTONED_SLO_ID.to_owned();
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("tombstoned SLO-PRIVACY-001 must stay inactive");
        assert!(matches!(err, SloAccountingError::TombstoneSloActive(_)));
        emit_jsonl_case(
            "mutation_tombstone_privacy_slo_refused",
            &src_d,
            &fix_d,
            &format!("slo={TOMBSTONED_SLO_ID},resealed=true"),
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 7. Unresolved / drift-as-direct cost reference (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.cost_op_id = Some("COST-DELETE-001".to_owned()); // drift:DRIFT-011!
        m.claims_direct_cost_proof = true;
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("drift cost claimed as direct must fail");
        assert!(matches!(
            err,
            SloAccountingError::UnresolvedCostReference(_)
        ));
        emit_jsonl_case(
            "mutation_drift_cost_claimed_direct_refused",
            &src_d,
            &fix_d,
            "cost=COST-DELETE-001,drift=DRIFT-011,resealed=true",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 8. Zero-error sample falsely claiming zero underlying rate (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        if let Some(ref mut pe) = m.property_exposure {
            pe.claimed_zero_underlying_rate = true;
        }
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("zero-error claiming zero rate must fail");
        assert!(matches!(err, SloAccountingError::ZeroRateFallacy(_)));
        emit_jsonl_case(
            "mutation_zero_error_zero_rate_fallacy_refused",
            &src_d,
            &fix_d,
            "errors=0,N=8,resealed=true",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 9. Pooling frame-level repetitions as independent sites (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        if let Some(ref mut pe) = m.property_exposure {
            pe.claimed_independent_sites = 8; // only 2 distinct properties!
        }
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("pooling frame repetitions as sites must fail");
        assert!(matches!(err, SloAccountingError::SitePoolingFallacy(_)));
        emit_jsonl_case(
            "mutation_site_pooling_fallacy_refused",
            &src_d,
            &fix_d,
            "distinct_properties=2,claimed_sites=8,resealed=true",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 10. Cold and warm tails pooled into one distribution (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.pooled_cold_warm_tail = true;
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("pooled cold/warm tails must fail");
        assert!(matches!(err, SloAccountingError::ColdWarmPooled(_)));
        emit_jsonl_case(
            "mutation_pooled_cold_warm_tail_refused",
            &src_d,
            &fix_d,
            "cold_warm_pooled=true,resealed=true",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 11. Insufficient exposure hiding behind qualified pass (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        if let Some(ref mut pe) = m.property_exposure {
            pe.insufficient_exposure_declared = false;
        }
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("undeclared insufficient exposure must fail");
        assert!(matches!(
            err,
            SloAccountingError::InsufficientExposureClaim(_)
        ));
        emit_jsonl_case(
            "mutation_insufficient_exposure_undisclosed_refused",
            &src_d,
            &fix_d,
            "observed_days=4.5,required_days=14.0,resealed=true",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // 12. Missing qualification lane receipt/unavailability (and recompute digest!).
    {
        let t0 = Instant::now();
        let mut m = nominal.clone();
        m.lane_accounting.pop();
        m.reseal()?;
        let err = verify_slo_measurement_receipt(&m, &boundary, &inv)
            .expect_err("missing lane accounting must fail");
        assert!(matches!(
            err,
            SloAccountingError::IncompleteLaneAccounting(_)
        ));
        emit_jsonl_case(
            "mutation_incomplete_16_lane_accounting_refused",
            &src_d,
            &fix_d,
            "lanes=15/16,resealed=true",
            "refused",
            "refused",
            t0.elapsed().as_secs_f64() * 1000.0,
            0,
            0,
            err.code(),
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // -------------------------------------------------------------------------
    // Positive Path: Identical replay from approved boundary + separated cold/warm
    // tails + honest modeled oracle separation + disk FSAC v1/v2 migration!
    // -------------------------------------------------------------------------
    {
        let t0 = Instant::now();
        verify_slo_measurement_receipt(&nominal, &boundary, &inv)?;
        let (replay, _) = build_observed_wall_fixture(&inv)?;
        assert_eq!(nominal.receipt_digest, replay.receipt_digest);
        verify_slo_measurement_receipt(&replay, &boundary, &inv)?;

        // Also verify a cleanly labeled ModeledDeterministicOracle receipt passes ONLY as modeled!
        let query_row = inv
            .active_slos
            .get("SLO-QUERY-001")
            .ok_or("missing SLO-QUERY-001")?;
        let mut modeled = SloMeasurementReceipt {
            slo_id: "SLO-QUERY-001".to_owned(),
            cost_op_id: Some("COST-QUERY-001".to_owned()),
            claims_direct_cost_proof: false, // drift:DRIFT-013 honestly declared!
            evidence_class: EvidenceClass::ModeledDeterministicOracle,
            clock_source: ClockSource::ModeledFormula,
            formula_derivation_tag: Some(
                "slo_query_001::deterministic_warm_query_latency_ms".to_owned(),
            ),
            declared_scope: query_row.measurement_surface.clone(),
            host_identity: boundary.declared_host_identity.clone(),
            workload_digest: boundary.declared_workload_digest,
            input_digest: boundary.declared_input_digest,
            scheduled_trials: 1,
            reconciled_cost_samples: 1,
            cold_p95_ms: None,
            warm_p95_ms: None,
            pooled_cold_warm_tail: false,
            property_exposure: None,
            lane_accounting: full_16_lane_accounting(&inv),
            samples: vec![TrialSampleRecord {
                trial_index: 1,
                property_id: "prop:model-oracle".to_owned(),
                temperature: TemperatureClass::NotApplicable,
                outcome: TrialOutcomeKind::Passed,
                started_ns: 0,
                finished_ns: 0,
                observed_wall_ms: 0.0,
                modeled_latency_ms: Some(1.68),
                blind_time_ns: 0,
                cost_bytes: 512,
            }],
            claimed_global_achieved: false,
            receipt_digest: ContentDigest::sha256(b"unsealed"),
        };
        modeled.reseal()?;
        let modeled_boundary = ApprovedMeasurementBoundary {
            declared_host_identity: boundary.declared_host_identity.clone(),
            declared_workload_digest: boundary.declared_workload_digest,
            declared_input_digest: boundary.declared_input_digest,
            original_scheduled_trials: 1,
            raw_observed_timeouts: 0,
            require_cold_warm_separation: false,
        };
        verify_slo_measurement_receipt(&modeled, &modeled_boundary, &inv)?;

        let verdict_d = seal_accounting_verdict_digest(
            inv.inventory_digest,
            &[nominal.receipt_digest, modeled.receipt_digest],
            true,
            TimestampNs(1_765_600_000_000_000_000),
        );
        emit_jsonl_case(
            "nominal_observed_wall_modeled_separation_and_replay_parity",
            &src_d,
            &fix_d,
            &format!(
                "goal={SLO_ACCOUNTING_GOAL_ID},cold_p95=100.0,warm_p95=5.0,lanes=16,verdict={verdict_d}"
            ),
            "admitted",
            "admitted",
            t0.elapsed().as_secs_f64() * 1000.0,
            8104,
            0,
            "OK",
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    // Durable FSAC v1 -> v2 on-disk migration & checked rollback.
    {
        let t0 = Instant::now();
        let dir = OwnedTempDir::new("fsac-disk")?;
        let mut v1 = SloAccountingWireRecord {
            format_version: SLO_ACCOUNTING_VERSION_1,
            inventory_digest: inv.inventory_digest,
            active_slo_count: 28,
            cost_operation_count: 41,
            direct_proof_count: 22,
            drift_proof_count: 19,
            measurement_receipt_digest: nominal.receipt_digest,
            sealed_at: TimestampNs(1_765_600_000_000_000_000),
            all_16_lanes_accounted: false,
            paired_property_count: 0,
            cold_warm_separated: false,
            record_digest: ContentDigest::sha256(b"placeholder"),
        };
        v1.record_digest = v1.compute_digest()?;
        let v1_path = dir.0.join("accounting_v1.fsac");
        fs::write(&v1_path, v1.to_canonical_bytes()?)?;

        let mut cold_v2 = SloAccountingWireRecord::from_canonical_bytes(&fs::read(&v1_path)?)?;
        assert_eq!(cold_v2.format_version, SLO_ACCOUNTING_VERSION_2);
        assert_eq!(
            cold_v2.rollback_to_v1_checked()?.to_canonical_bytes()?,
            fs::read(&v1_path)?
        );

        cold_v2.all_16_lanes_accounted = true;
        cold_v2.paired_property_count = 2;
        cold_v2.cold_warm_separated = true;
        cold_v2.record_digest = cold_v2.compute_digest()?;
        let v2_path = dir.0.join("accounting_v2.fsac");
        let v2_wire = cold_v2.to_canonical_bytes()?;
        fs::write(&v2_path, &v2_wire)?;

        let reopened = SloAccountingWireRecord::from_canonical_bytes(&fs::read(&v2_path)?)?;
        assert_eq!(reopened, cold_v2);
        assert!(matches!(
            reopened.rollback_to_v1_checked(),
            Err(SloAccountingError::LossyRollbackRefused { .. })
        ));
        let (downgraded, omitted) = reopened.rollback_to_v1_with_omission_report()?;
        assert_eq!(downgraded.format_version, SLO_ACCOUNTING_VERSION_1);
        assert_eq!(omitted.len(), 3);

        emit_jsonl_case(
            "fsac_v1_v2_disk_migration_and_rollback",
            &src_d,
            &format!("{}", ContentDigest::sha256(&v2_wire)),
            "v1->v2:slos=28,costs=41,lanes=16,cold_warm=true",
            "migrated_and_verified",
            "migrated_and_verified",
            t0.elapsed().as_secs_f64() * 1000.0,
            v2_wire.len() as u64,
            0,
            "OK",
            "scripts/e2e/rc_t39_contract.sh --working-tree",
        )?;
    }

    Ok(())
}
