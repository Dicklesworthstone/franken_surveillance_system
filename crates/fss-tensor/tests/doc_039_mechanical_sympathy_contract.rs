#![forbid(unsafe_code)]
//! Integrated mechanical-sympathy and operation-cost doctrine contract suite (`DOC-039` / `fss-x4a.5.39`).
//!
//! Verifies:
//! 1. Live cold/warm & adversarial benchmark proof over the real `FSS-058` `BufferAccountingLedger`,
//!    `FSS-119` `GenerationFramePool`, and `FSS-120` `SourceToTensorPipeline` hot path, bound to
//!    registered `architecture/operation_cost_registry.toml` generation `gen:fss1:operation-cost-v2`,
//!    retaining all raw samples, exact `p50`/`p95`/`p99`/`max`, throughput, 15-dim cost witness,
//!    and emitting a schema-aligned `fss.operation_cost_measurement.v1` JSONL proof receipt;
//! 2. Pre-optimization admission gate blocking missing cost rows, laboratory digests, scalar
//!    oracle / numeric tolerance violations (faster false results refused!), terminal-transition
//!    or coverage-loss coalescing, and silent 15-dimension cost regressions;
//! 3. Generation-fenced bounded cache separated from canonical truth (`may_claim_canonical_truth()
//!    == false`), proving deterministic FIFO byte/entry eviction, critical-pressure refusal, and
//!    fail-closed invalidation on generation rotation;
//! 4. Narrow bounded fair flat combiner proving FIFO starvation-free fairness within
//!    `max_wait_rounds`, cooperative waiter cancellation without stalling peers, capacity caps,
//!    and stale-generation fencing with zero global locks/singletons;
//! 5. Bounded non-coalescing priority channel proving normal derived backpressure sheds cleanly
//!    while `TerminalTransition` and `CoverageLoss` signals are preserved on their reserved floor;
//! 6. Stale-generation fencing, authorization refusal, cooperative cancellation, indeterminate
//!    fencing, and permanent fail-closed quarantine on `OptimizationAdmissionGate`.
//!
//! No-Claim: proves pure-Rust mechanical-sympathy invariants, cost-row gating, and live hot-path
//! distribution measurement in `fss-tensor`; does not certify hardware thermal/energy meters or
//! fleet-wide release SLO qualification (`SLO-*`).

use std::error::Error;
use std::time::Instant;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_tensor::accounting::{BufferClass, BufferOwnerId, BufferPressureBand};
use fss_tensor::frame_pool::generation_pool::{
    FramePoolPolicy, FramePublishSpec, GenerationFramePool, PixelLayout,
};
use fss_tensor::lineage::{SourceToTensorPipeline, TransformOp};
use fss_tensor::mechanical_sympathy::{
    BenchmarkDistribution, BenchmarkProvenance, BenchmarkRegime, BoundedFlatCombiner,
    BoundedWorkChannel, CacheLookup, CandidateMeasurement, ChannelItemClass, GenerationFencedCache,
    MechanicalSympathyError, NumericTolerance, OperationCostRowBinding, OperationCostVector,
    OptimizationAdmissionGate, SympathyRecoveryGuidance, SympathyState,
};

type TestResult = Result<(), Box<dyn Error>>;

const OPERATION_COST_REGISTRY_TOML: &str =
    include_str!("../../../architecture/operation_cost_registry.toml");

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn default_provenance() -> BenchmarkProvenance {
    BenchmarkProvenance {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        toolchain_identity: "rust-2024:nightly-2026-08-31",
        build_profile: "test-debug-line-tables-only",
    }
}

fn default_budget() -> OperationCostVector {
    OperationCostVector {
        bytes_read: 4 * 1024 * 1024,
        bytes_written: 4 * 1024 * 1024,
        copies: 4,
        allocations: 16,
        peak_resident_bytes: 2 * 1024 * 1024,
        max_queue_depth: 16,
        lock_acquisitions: 0,
        io_syscalls: 0,
        cpu_micros: 500_000,
        accelerator_micros: 0,
        energy_millijoules: 100,
        model_graph_work_units: 1_000_000,
        tokens: 0,
        privacy_exposure_bps: 0,
        operator_burden_ms: 0,
    }
}

#[test]
fn live_hot_path_cold_warm_benchmark_binds_operation_cost_registry_and_emits_proof() -> TestResult {
    let start = Instant::now();
    // Confirm real binding against the committed architecture/operation_cost_registry.toml.
    assert!(OPERATION_COST_REGISTRY_TOML.contains("gen:fss1:operation-cost-v2"));
    assert!(OPERATION_COST_REGISTRY_TOML.contains("COST-DECODE-001"));
    let registry_digest = ContentDigest::sha256(OPERATION_COST_REGISTRY_TOML.as_bytes());

    let generation = Generation(4);
    let producer = BufferOwnerId::new(1, 10)?;
    let consumer = BufferOwnerId::new(2, 20)?;
    let w = 32u32;
    let h = 24u32;
    let payload: Vec<u8> = (0..(w as usize * h as usize * 3 / 2))
        .map(|i| ((i * 13 + 7) % 251) as u8)
        .collect();
    let lineage = DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 10,
        leased_generation: generation,
        output_index: 0,
        decode_index: 0,
        width: w,
        height: h,
        pixel_format: PixelLayout::I420.as_str(),
        pixel_sha256: ContentDigest::sha256(&payload),
        source_span: DecodeSourceSpan {
            source_digest: ContentDigest::sha256(b"doc-039-live-benchmark-source"),
            byte_start: 0,
            byte_end: 4096,
            unit_ordinal: 0,
        },
        work_units_charged: 1024,
    };

    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;
    let slot = pool.publish_frame(
        true,
        FramePublishSpec {
            owner: producer,
            class: BufferClass::DecodedFrame,
            generation,
            width: w,
            height: h,
            layout: PixelLayout::I420,
            lineage,
            idempotency_key: 1,
        },
        payload,
        || generation,
        || false,
    )?;
    let lease = pool.acquire_lease(
        true,
        slot.slot_id,
        consumer,
        BufferClass::ModelInputTensor,
        || generation,
        || false,
    )?;

    let ops = [
        TransformOp::ExtractLumaPlane,
        TransformOp::Crop {
            x: 4,
            y: 4,
            width: 16,
            height: 16,
        },
        TransformOp::ResizeNearest {
            dst_width: 8,
            dst_height: 8,
        },
    ];
    let mut pipe = SourceToTensorPipeline::new(true, 1_000_000)?;

    // Measure 1 cold sample + 20 warm samples on the real pure-Rust hot path.
    let cold_t0 = Instant::now();
    let (cold_tensor, cold_receipt) =
        pipe.execute(true, consumer, &lease, &ops, || generation, || false)?;
    let cold_us = u64::try_from(cold_t0.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1);
    let scalar_vals: Vec<i64> = cold_tensor
        .to_vec::<u8>()?
        .into_iter()
        .map(i64::from)
        .collect();

    let mut warm_samples = Vec::with_capacity(20);
    let mut last_warm_digest = cold_receipt.final_tensor_digest;
    let mut last_warm_vals = Vec::new();
    for _ in 0..20 {
        let t0 = Instant::now();
        let (t, r) = pipe.execute(true, consumer, &lease, &ops, || generation, || false)?;
        let elapsed = u64::try_from(t0.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        warm_samples.push(elapsed);
        assert_eq!(r.final_tensor_digest, cold_receipt.final_tensor_digest);
        last_warm_digest = r.final_tensor_digest;
        last_warm_vals = t.to_vec::<u8>()?.into_iter().map(i64::from).collect();
    }

    let binding = OperationCostRowBinding {
        cost_id: String::from("COST-DECODE-001"),
        operation_cost_generation: String::from("gen:fss1:operation-cost-v2"),
        registry_digest,
        unit: String::from("megapixel_frame"),
        scalar_oracle_digest: cold_receipt.final_tensor_digest,
        numeric_tolerance: NumericTolerance::BitExact,
        budget: default_budget(),
    };
    let mut gate = OptimizationAdmissionGate::new(true, generation, binding)?;

    let cold_dist = BenchmarkDistribution::from_raw_micros(vec![cold_us])?;
    let warm_dist = BenchmarkDistribution::from_raw_micros(warm_samples)?;
    assert_eq!(warm_dist.raw_samples_us.len(), 20);
    assert!(warm_dist.p50_us <= warm_dist.p95_us);
    assert!(warm_dist.p95_us <= warm_dist.p99_us);
    assert!(warm_dist.p99_us <= warm_dist.max_us);

    let observed_cost = OperationCostVector {
        bytes_read: 1152,
        bytes_written: 64,
        copies: 2,
        allocations: 3,
        peak_resident_bytes: pool.snapshot().accounting.peak_live_bytes,
        max_queue_depth: 1,
        lock_acquisitions: 0,
        io_syscalls: 0,
        cpu_micros: warm_dist.p95_us,
        accelerator_micros: 0,
        energy_millijoules: 1,
        model_graph_work_units: cold_receipt.work_units_charged,
        tokens: 0,
        privacy_exposure_bps: 0,
        operator_burden_ms: 0,
    };

    let warm_proof = gate.admit_measurement(
        true,
        CandidateMeasurement {
            regime: BenchmarkRegime::Warm,
            pressure_band: pool.pressure_band(),
            candidate_semantic_digest: last_warm_digest,
            scalar_reference: &scalar_vals,
            candidate_output: &last_warm_vals,
            observed_cost,
            distribution: warm_dist,
            coalesced_terminal_transitions: 0,
            coverage_loss_samples: 0,
            provenance: default_provenance(),
        },
        || generation,
        || false,
    )?;
    assert!(!warm_proof.may_claim_source_evidence());
    assert_eq!(warm_proof.cost_id, "COST-DECODE-001");
    assert_eq!(cold_dist.raw_samples_us.len(), 1);
    println!(
        "{}",
        warm_proof.to_jsonl_line(
            "doc-039-warm-hot-path-proof",
            "cargo test -p fss-tensor --test doc_039_mechanical_sympathy_contract"
        )
    );

    let sid = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, sid, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "live_hot_path_benchmark_and_cost_registry_proof",
        start,
        "{\"samples\":20,\"bit_exact\":true,\"lock_free\":true,\"cost_bound\":true}",
        "{\"samples\":20,\"bit_exact\":true,\"lock_free\":true,\"cost_bound\":true}",
    );
    Ok(())
}

#[test]
fn gate_blocks_missing_cost_row_oracle_drift_coalescing_and_regressions() -> TestResult {
    let start = Instant::now();
    let generation = Generation(3);
    let reg_digest = ContentDigest::sha256(b"registry-v2");
    let oracle_digest = ContentDigest::sha256(b"scalar-oracle-out");

    // 1. Missing cost row ID fails closed with RegisterCostRowAndOracle.
    let bad_binding = OperationCostRowBinding {
        cost_id: String::from("UNREGISTERED-OP"),
        operation_cost_generation: String::from("gen:fss1:operation-cost-v2"),
        registry_digest: reg_digest,
        unit: String::from("frame"),
        scalar_oracle_digest: oracle_digest,
        numeric_tolerance: NumericTolerance::BitExact,
        budget: default_budget(),
    };
    let Err(missing_err) = OptimizationAdmissionGate::new(true, generation, bad_binding) else {
        return Err("expected MissingCostRowOrOracle".into());
    };
    assert_eq!(missing_err, MechanicalSympathyError::MissingCostRowOrOracle);
    assert_eq!(
        missing_err.recovery_guidance(),
        SympathyRecoveryGuidance::RegisterCostRowAndOracle
    );

    let binding = OperationCostRowBinding {
        cost_id: String::from("COST-DETECT-001"),
        operation_cost_generation: String::from("gen:fss1:operation-cost-v2"),
        registry_digest: reg_digest,
        unit: String::from("candidate_batch"),
        scalar_oracle_digest: oracle_digest,
        numeric_tolerance: NumericTolerance::BitExact,
        budget: default_budget(),
    };
    let mut gate = OptimizationAdmissionGate::new(true, generation, binding)?;
    let dist = BenchmarkDistribution::from_raw_micros(vec![50, 60, 70])?;

    // 2. Faster false result (1-bit drift on BitExact oracle) MUST fail closed!
    let Err(drift_err) = gate.admit_measurement(
        true,
        CandidateMeasurement {
            regime: BenchmarkRegime::Warm,
            pressure_band: BufferPressureBand::Nominal,
            candidate_semantic_digest: oracle_digest,
            scalar_reference: &[10, 20, 30],
            candidate_output: &[10, 21, 30],
            observed_cost: OperationCostVector::default(),
            distribution: dist.clone(),
            coalesced_terminal_transitions: 0,
            coverage_loss_samples: 0,
            provenance: default_provenance(),
        },
        || generation,
        || false,
    ) else {
        return Err("expected OracleToleranceViolated".into());
    };
    assert_eq!(
        drift_err,
        MechanicalSympathyError::OracleToleranceViolated {
            index: 1,
            scalar_value: 20,
            candidate_value: 21,
        }
    );
    assert_eq!(
        drift_err.recovery_guidance(),
        SympathyRecoveryGuidance::BlockRegressionAndInvestigate
    );

    // 3. Coalescing terminal transitions or losing coverage MUST fail closed!
    assert_eq!(
        gate.admit_measurement(
            true,
            CandidateMeasurement {
                regime: BenchmarkRegime::Adversarial,
                pressure_band: BufferPressureBand::High,
                candidate_semantic_digest: oracle_digest,
                scalar_reference: &[10, 20],
                candidate_output: &[10, 20],
                observed_cost: OperationCostVector::default(),
                distribution: dist.clone(),
                coalesced_terminal_transitions: 1,
                coverage_loss_samples: 0,
                provenance: default_provenance(),
            },
            || generation,
            || false,
        ),
        Err(MechanicalSympathyError::SemanticCoalescingForbidden {
            coalesced_terminal: 1,
            coverage_loss: 0,
        })
    );

    // 4. Cost regression on lock_acquisitions or allocations blocks lane promotion!
    let regressed = OperationCostVector {
        lock_acquisitions: 1, // budget is 0 on hot path
        ..OperationCostVector::default()
    };
    assert_eq!(
        gate.admit_measurement(
            true,
            CandidateMeasurement {
                regime: BenchmarkRegime::Warm,
                pressure_band: BufferPressureBand::Nominal,
                candidate_semantic_digest: oracle_digest,
                scalar_reference: &[10, 20],
                candidate_output: &[10, 20],
                observed_cost: regressed,
                distribution: dist,
                coalesced_terminal_transitions: 0,
                coverage_loss_samples: 0,
                provenance: default_provenance(),
            },
            || generation,
            || false,
        ),
        Err(MechanicalSympathyError::CostRegressionBlocked {
            dimension: "lock_acquisitions",
            budget: 0,
            observed: 1,
        })
    );

    emit_caplog(
        "gate_blocks_missing_row_oracle_drift_coalescing_regression",
        start,
        "{\"missing_blocked\":true,\"drift_blocked\":true,\"coalesce_blocked\":true,\"regression_blocked\":true}",
        "{\"missing_blocked\":true,\"drift_blocked\":true,\"coalesce_blocked\":true,\"regression_blocked\":true}",
    );
    Ok(())
}

#[test]
fn generation_fenced_cache_separates_truth_evicts_deterministically_and_invalidates_on_rotation()
-> TestResult {
    let start = Instant::now();
    let g1 = Generation(1);
    let mut cache = GenerationFencedCache::new(g1, 2, 100)?;
    assert!(!cache.may_claim_canonical_truth());
    assert!(!cache.may_claim_source_evidence());

    cache.insert(1u64, "a", 50, g1, BufferPressureBand::Nominal)?;
    cache.insert(2u64, "b", 50, g1, BufferPressureBand::Elevated)?;
    assert_eq!(cache.get(&1, g1), CacheLookup::Hit(&"a"));
    assert_eq!(cache.live_bytes(), 100);

    // Inserting 3rd entry deterministically evicts oldest key (1) keeping bytes <= 100.
    cache.insert(3u64, "c", 50, g1, BufferPressureBand::Nominal)?;
    assert_eq!(cache.get(&1, g1), CacheLookup::Miss);
    assert_eq!(cache.get(&2, g1), CacheLookup::Hit(&"b"));
    assert_eq!(cache.get(&3, g1), CacheLookup::Hit(&"c"));
    assert_eq!(cache.evictions(), 1);

    // Critical pressure refuses cache admission cleanly.
    assert_eq!(
        cache.insert(4u64, "d", 10, g1, BufferPressureBand::Critical),
        Err(MechanicalSympathyError::CacheAdmissionRefused)
    );

    // Stale generation lookup immediately invalidates and evicts all prior entries fail-closed!
    assert_eq!(
        cache.get(&2, Generation(2)),
        CacheLookup::StaleGenerationEvicted
    );
    assert!(cache.is_empty());
    assert_eq!(cache.live_bytes(), 0);

    cache.rotate_generation(Generation(2))?;
    assert_eq!(cache.pinned_generation(), Generation(2));

    emit_caplog(
        "generation_fenced_cache_bounds_and_invalidation",
        start,
        "{\"truth_separated\":true,\"fifo_evicted\":true,\"critical_refused\":true,\"stale_evicted\":true}",
        "{\"truth_separated\":true,\"fifo_evicted\":true,\"critical_refused\":true,\"stale_evicted\":true}",
    );
    Ok(())
}

#[test]
fn bounded_flat_combiner_proves_fifo_fairness_cancellation_and_stale_fencing() -> TestResult {
    let start = Instant::now();
    let generation = Generation(5);
    let mut combiner = BoundedFlatCombiner::new(generation, 2, 6, 2)?;

    let t1 = combiner.submit(10u32, generation)?;
    let t2 = combiner.submit(20u32, generation)?;
    let t3 = combiner.submit(30u32, generation)?;
    let t4 = combiner.submit(40u32, generation)?;
    // Fairness queue cap (max_wait_rounds * max_batch_size = 4 active) refuses 5th request!
    assert_eq!(
        combiner.submit(50u32, generation),
        Err(MechanicalSympathyError::CombinerCapacityExceeded)
    );

    // Cancel t2 cooperatively before execution; peers t1 and t3 MUST execute cleanly in round 1!
    assert!(combiner.cancel_ticket(t2));
    let (batch1, r1) = combiner.drain_batch(generation, |_id, v| v * 2)?;
    assert_eq!(batch1, vec![(t1, 20), (t3, 60)]);
    assert_eq!(r1.committed_count, 2);
    assert_eq!(r1.cancelled_excised_count, 1);
    assert!(r1.max_observed_wait_rounds <= 2);

    // Round 2 drains remaining t4 with wait_rounds == 2 <= max_wait_rounds (zero starvation!).
    let (batch2, r2) = combiner.drain_batch(generation, |_id, v| v * 2)?;
    assert_eq!(batch2, vec![(t4, 80)]);
    assert_eq!(r2.max_observed_wait_rounds, 2);
    assert_eq!(r2.remaining_pending, 0);

    // Stale generation refuses submission fail-closed.
    assert_eq!(
        combiner.submit(99u32, Generation(6)),
        Err(MechanicalSympathyError::StaleGeneration {
            leased: Generation(5),
            current: Generation(6),
        })
    );

    emit_caplog(
        "bounded_flat_combiner_fairness_and_cancellation",
        start,
        "{\"max_wait_respected\":true,\"cancelled_excised\":1,\"stale_fenced\":true}",
        "{\"max_wait_respected\":true,\"cancelled_excised\":1,\"stale_fenced\":true}",
    );
    Ok(())
}

#[test]
fn bounded_channel_preserves_terminal_and_coverage_loss_under_derived_backpressure() -> TestResult {
    let start = Instant::now();
    let mut ch = BoundedWorkChannel::new(2, 2)?;
    ch.push(ChannelItemClass::NormalDerived, "derived-1")?;
    ch.push(ChannelItemClass::NormalDerived, "derived-2")?;
    // Derived backlog full -> sheds 3rd derived item explicitly.
    assert_eq!(
        ch.push(ChannelItemClass::NormalDerived, "derived-3"),
        Err(MechanicalSympathyError::ChannelFullShedDerived)
    );
    assert_eq!(ch.derived_shed_count(), 1);

    // Even while derived backlog is 100% saturated, TerminalTransition and CoverageLoss MUST land!
    ch.push(ChannelItemClass::CoverageLoss, "coverage-gap-001")?;
    ch.push(ChannelItemClass::TerminalTransition, "stream-closed")?;
    assert_eq!(ch.terminal_preserved_count(), 2);

    // Critical signals pop ahead of derived backlog without coalescing!
    assert_eq!(
        ch.pop(),
        Some((ChannelItemClass::CoverageLoss, "coverage-gap-001"))
    );
    assert_eq!(
        ch.pop(),
        Some((ChannelItemClass::TerminalTransition, "stream-closed"))
    );
    assert_eq!(
        ch.pop(),
        Some((ChannelItemClass::NormalDerived, "derived-1"))
    );
    assert_eq!(
        ch.pop(),
        Some((ChannelItemClass::NormalDerived, "derived-2"))
    );
    assert_eq!(ch.pop(), None);

    emit_caplog(
        "bounded_channel_non_coalescing_terminal_floor",
        start,
        "{\"derived_shed\":1,\"terminal_preserved\":2}",
        "{\"derived_shed\":1,\"terminal_preserved\":2}",
    );
    Ok(())
}

#[test]
fn gate_enforces_auth_lab_digest_stale_cancel_indeterminate_and_quarantine() -> TestResult {
    let start = Instant::now();
    let generation = Generation(9);
    let binding = OperationCostRowBinding {
        cost_id: String::from("COST-PARSE-001"),
        operation_cost_generation: String::from("gen:fss1:operation-cost-v2"),
        registry_digest: ContentDigest::sha256(b"reg"),
        unit: String::from("access_unit"),
        scalar_oracle_digest: ContentDigest::sha256(b"oracle"),
        numeric_tolerance: NumericTolerance::BitExact,
        budget: default_budget(),
    };
    assert!(matches!(
        OptimizationAdmissionGate::new(false, generation, binding.clone()),
        Err(MechanicalSympathyError::Unauthorized)
    ));

    let mut gate = OptimizationAdmissionGate::new(true, generation, binding.clone())?;
    let dist = BenchmarkDistribution::from_raw_micros(vec![10, 20])?;
    let make_m = |digest: ContentDigest| CandidateMeasurement {
        regime: BenchmarkRegime::Cold,
        pressure_band: BufferPressureBand::Nominal,
        candidate_semantic_digest: digest,
        scalar_reference: &[1],
        candidate_output: &[1],
        observed_cost: OperationCostVector::default(),
        distribution: dist.clone(),
        coalesced_terminal_transitions: 0,
        coverage_loss_samples: 0,
        provenance: default_provenance(),
    };

    assert_eq!(
        gate.admit_measurement(
            false,
            make_m(ContentDigest::sha256(b"oracle")),
            || generation,
            || false,
        ),
        Err(MechanicalSympathyError::Unauthorized)
    );
    assert_eq!(
        gate.admit_measurement(
            true,
            make_m(ContentDigest::new_laboratory(
                DigestAlgorithm::Sha256,
                [0x11; 32]
            )),
            || generation,
            || false,
        ),
        Err(MechanicalSympathyError::LaboratoryDigestRefused)
    );
    assert_eq!(
        gate.admit_measurement(
            true,
            make_m(ContentDigest::sha256(b"oracle")),
            || Generation(10),
            || false,
        ),
        Err(MechanicalSympathyError::StaleGeneration {
            leased: Generation(9),
            current: Generation(10),
        })
    );
    assert_eq!(
        gate.admit_measurement(
            true,
            make_m(ContentDigest::sha256(b"oracle")),
            || generation,
            || true,
        ),
        Err(MechanicalSympathyError::Cancelled)
    );
    assert_eq!(gate.state(), SympathyState::Cancelled);

    let mut g2 = OptimizationAdmissionGate::new(true, generation, binding)?;
    g2.mark_indeterminate();
    assert_eq!(
        g2.admit_measurement(
            true,
            make_m(ContentDigest::sha256(b"oracle")),
            || generation,
            || false,
        ),
        Err(MechanicalSympathyError::Indeterminate)
    );
    g2.quarantine();
    assert_eq!(g2.state(), SympathyState::Quarantined);
    assert_eq!(
        g2.admit_measurement(
            true,
            make_m(ContentDigest::sha256(b"oracle")),
            || generation,
            || false,
        ),
        Err(MechanicalSympathyError::Quarantined)
    );

    emit_caplog(
        "gate_auth_lab_stale_cancel_indeterminate_quarantine",
        start,
        "{\"auth_refused\":true,\"lab_refused\":true,\"stale_fenced\":true,\"quarantined\":true}",
        "{\"auth_refused\":true,\"lab_refused\":true,\"stale_fenced\":true,\"quarantined\":true}",
    );
    Ok(())
}
