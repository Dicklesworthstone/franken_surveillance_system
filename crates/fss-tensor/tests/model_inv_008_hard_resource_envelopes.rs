#![forbid(unsafe_code)]
//! Contract, 8-axis boundary sweep, pressure-abstention, bounded-queue, tile-scratch,
//! cancellation/quiescence, crash/reconciliation, and provenance verification suite for
//! `MODEL-INV-008` (`fss-x4a.14.23.14`): **resource envelopes are hard**.
//!
//! Emits secret-free `CAPLOG` JSONL lines matching
//! `scripts/e2e/model_inv_008_hard_resource_envelopes.sh`.

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_tensor::accounting::{BufferOwnerId, BufferPressureBand};
use fss_tensor::dtype::DType;
use fss_tensor::model_host_proof::verify_secret_and_media_free_logs;
use fss_tensor::pyramid_accel::{CacheTilePlan, HardwareProfileFact, ThermalPressureState};
use fss_tensor::resource_envelope::{
    EnvelopeCx, EnvelopeError, EnvelopeOutcome, EnvelopePoolState, EnvelopeResourceAxis,
    HardEnvelopePolicy, HardResourceEnvelopePool, JobEnvelopeRequest, JobPriorityClass,
    MODEL_INV_008_AUTHORITATIVE_MIRRORS, MODEL_INV_008_ID, MODEL_INV_008_PROVENANCE_SHA256,
    MODEL_INV_008_SOURCE_CONTRACT, ModelResourceAxes,
};

fn emit_caplog(step: &str, details_json: &str) {
    println!(
        "CAPLOG {{\"schema\":\"fss.caplog.v1\",\"bead\":\"fss-x4a.14.23.14\",\"req\":\"{MODEL_INV_008_ID}\",\"step\":\"{step}\",\"details\":{details_json}}}"
    );
}

fn default_policy() -> HardEnvelopePolicy {
    let per_job = ModelResourceAxes {
        input_bytes: 1_048_576,
        decoded_pixels: 2_073_600,
        tokens: 2_048,
        activation_bytes: 8_388_608,
        scratch_bytes: 4_194_304,
        operator_work_units: 100_000_000,
        deadline_ns: 50_000_000,
        output_bytes: 1_048_576,
    };
    let pool = ModelResourceAxes {
        input_bytes: per_job.input_bytes * 2,
        decoded_pixels: per_job.decoded_pixels * 2,
        tokens: per_job.tokens * 2,
        activation_bytes: per_job.activation_bytes * 2,
        scratch_bytes: per_job.scratch_bytes * 2,
        operator_work_units: per_job.operator_work_units * 2,
        deadline_ns: per_job.deadline_ns,
        output_bytes: per_job.output_bytes * 2,
    };
    HardEnvelopePolicy {
        pool_limits: pool,
        per_job_limits: per_job,
        max_queue_depth: 3,
        safety_floor_slots: 1,
    }
}

fn base_cx(gen_id: Generation) -> EnvelopeCx {
    EnvelopeCx {
        authorized: true,
        capability_digest: ContentDigest::sha256(b"minv008-cap-v1"),
        privacy_policy_digest: ContentDigest::sha256(b"minv008-priv-v1"),
        leased_generation: gen_id,
        model_generation: Generation::from_u64(10),
        preprocess_generation: Generation::from_u64(11),
        operator_registry_generation: Generation::from_u64(12),
        calibration_generation: Generation::from_u64(13),
        runtime_generation: Generation::from_u64(14),
        memory_pressure: BufferPressureBand::Nominal,
        thermal_pressure: ThermalPressureState::Nominal,
        foreign_runtime_absent: true,
        runtime_download_disabled: true,
    }
}

fn base_req(owner: BufferOwnerId, key: u64, priority: JobPriorityClass) -> JobEnvelopeRequest {
    JobEnvelopeRequest {
        job_id: format!("minv008-job-{key}"),
        owner,
        idempotency_key: key,
        priority,
        requested: ModelResourceAxes {
            input_bytes: 262_144,
            decoded_pixels: 518_400,
            tokens: 256,
            activation_bytes: 1_048_576,
            scratch_bytes: 524_288,
            operator_work_units: 10_000_000,
            deadline_ns: 10_000_000,
            output_bytes: 131_072,
        },
        required_capability: "pure_rust_tiled".to_owned(),
        input_root: ContentDigest::sha256(format!("minv008-input-{key}").as_bytes()),
    }
}

#[test]
fn authoritative_source_mirrors_and_provenance_digest_are_exact() -> Result<(), Box<dyn Error>> {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let a = fs::read(repo_root.join(MODEL_INV_008_AUTHORITATIVE_MIRRORS[0]))?;
    let b = fs::read(repo_root.join(MODEL_INV_008_AUTHORITATIVE_MIRRORS[1]))?;
    assert_eq!(
        a, b,
        "both authoritative mirrors must remain byte-identical"
    );
    let digest = ContentDigest::sha256(&a).to_string();
    assert_eq!(
        digest,
        format!("sha256:{MODEL_INV_008_PROVENANCE_SHA256}"),
        "mirror digest must match pinned MODEL-INV-008 provenance SHA-256"
    );
    let text = std::str::from_utf8(&a)?;
    assert!(
        text.contains("resource envelopes are hard")
            || text.contains("Resource envelopes are hard"),
        "authoritative mirror must retain MODEL-INV-008 wording"
    );
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("input bytes"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("decoded pixels"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("tokens"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("activation memory"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("scratch memory"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("operator work"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("deadline"));
    assert!(MODEL_INV_008_SOURCE_CONTRACT.contains("output bytes"));

    emit_caplog(
        "authoritative_source_mirrors_and_provenance_digest_are_exact",
        &format!("{{\"mirrorDigest\":\"{digest}\",\"mirrorsChecked\":2}}"),
    );
    Ok(())
}

#[test]
fn all_eight_resource_axes_enforce_hard_bounds_atomically_without_leaks()
-> Result<(), Box<dyn Error>> {
    let gen_id = Generation::from_u64(3);
    let policy = default_policy();
    let mut pool = HardResourceEnvelopePool::new(true, gen_id, policy)?;
    let cx = base_cx(gen_id);
    let owner = BufferOwnerId::new(1, 10)?;

    // Sweep EVERY SINGLE ONE of the 8 normative axes at `per_job_limit + 1`!
    type AxisMutator = fn(&mut ModelResourceAxes, &ModelResourceAxes);
    let axis_mutations: [(EnvelopeResourceAxis, AxisMutator); 8] = [
        (EnvelopeResourceAxis::InputBytes, |r, lim| {
            r.input_bytes = lim.input_bytes + 1;
        }),
        (EnvelopeResourceAxis::DecodedPixels, |r, lim| {
            r.decoded_pixels = lim.decoded_pixels + 1;
        }),
        (EnvelopeResourceAxis::Tokens, |r, lim| {
            r.tokens = lim.tokens + 1;
        }),
        (EnvelopeResourceAxis::ActivationBytes, |r, lim| {
            r.activation_bytes = lim.activation_bytes + 1;
        }),
        (EnvelopeResourceAxis::ScratchBytes, |r, lim| {
            r.scratch_bytes = lim.scratch_bytes + 1;
        }),
        (EnvelopeResourceAxis::OperatorWorkUnits, |r, lim| {
            r.operator_work_units = lim.operator_work_units + 1;
        }),
        (EnvelopeResourceAxis::DeadlineNs, |r, lim| {
            r.deadline_ns = lim.deadline_ns + 1;
        }),
        (EnvelopeResourceAxis::OutputBytes, |r, lim| {
            r.output_bytes = lim.output_bytes + 1;
        }),
    ];

    for (idx, (expected_axis, mutate)) in axis_mutations.into_iter().enumerate() {
        let key = (idx as u64) + 1;
        let mut req = base_req(owner, key, JobPriorityClass::SafetyFloor);
        mutate(&mut req.requested, &policy.per_job_limits);
        let rec = pool.reserve(&cx, &req, || gen_id, || false)?;
        rec.verify()?;
        assert!(!rec.may_claim_source_evidence());
        assert!(!rec.grants_effect_authority);
        assert!(matches!(
            rec.outcome,
            EnvelopeOutcome::FailedBoundViolation { axis, .. } if axis == expected_axis
        ));
        // Atomic rollback: ZERO leaked capacity on ANY axis or queue slot!
        assert!(pool.live_axes().is_all_zero());
        assert_eq!(pool.live_queue_depth(), 0);
    }

    // Pool-wide aggregate limit: admit 2 jobs consuming full pool activation budget, 3rd fails atomically!
    let mut fill_a = base_req(owner, 100, JobPriorityClass::SafetyFloor);
    fill_a.requested.activation_bytes = policy.per_job_limits.activation_bytes;
    let mut fill_b = base_req(owner, 101, JobPriorityClass::SafetyFloor);
    fill_b.requested.activation_bytes = policy.per_job_limits.activation_bytes;
    let r_a = pool.reserve(&cx, &fill_a, || gen_id, || false)?;
    let r_b = pool.reserve(&cx, &fill_b, || gen_id, || false)?;
    let EnvelopeOutcome::Admitted {
        reservation_id: id_a,
        ..
    } = r_a.outcome
    else {
        return Err("expected fill_a admitted".into());
    };
    let EnvelopeOutcome::Admitted {
        reservation_id: id_b,
        ..
    } = r_b.outcome
    else {
        return Err("expected fill_b admitted".into());
    };

    let mut overflow_c = base_req(owner, 102, JobPriorityClass::SafetyFloor);
    overflow_c.requested.activation_bytes = 1;
    let r_c = pool.reserve(&cx, &overflow_c, || gen_id, || false)?;
    assert!(matches!(
        r_c.outcome,
        EnvelopeOutcome::FailedBoundViolation {
            axis: EnvelopeResourceAxis::ActivationBytes,
            required: 1,
            available: 0,
        }
    ));
    assert_eq!(pool.live_queue_depth(), 2);

    // Cleanly cancel both active reservations and prove zero residual capacity!
    let _ = pool.cancel_reservation(&cx, id_a, owner, || gen_id)?;
    let _ = pool.cancel_reservation(&cx, id_b, owner, || gen_id)?;
    assert!(pool.live_axes().is_all_zero());
    assert_eq!(pool.live_queue_depth(), 0);

    emit_caplog(
        "all_eight_resource_axes_enforce_hard_bounds_atomically_without_leaks",
        "{\"axesSwept\":8,\"poolExhaustionRefused\":true,\"zeroLeaksVerified\":true}",
    );
    Ok(())
}

#[test]
fn bounded_queue_safety_floor_and_pressure_abstention_never_flatten() -> Result<(), Box<dyn Error>>
{
    let gen_id = Generation::from_u64(4);
    let mut pool = HardResourceEnvelopePool::new(true, gen_id, default_policy())?;
    let owner = BufferOwnerId::new(2, 20)?;
    let cx = base_cx(gen_id);

    // Non-safety-floor jobs cap at max_queue_depth - safety_floor_slots = 3 - 1 = 2!
    let r1 = pool.reserve(
        &cx,
        &base_req(owner, 1, JobPriorityClass::StandardDerived),
        || gen_id,
        || false,
    )?;
    let r2 = pool.reserve(
        &cx,
        &base_req(owner, 2, JobPriorityClass::StandardDerived),
        || gen_id,
        || false,
    )?;
    let r3_refused = pool.reserve(
        &cx,
        &base_req(owner, 3, JobPriorityClass::StandardDerived),
        || gen_id,
        || false,
    )?;
    assert!(matches!(
        r3_refused.outcome,
        EnvelopeOutcome::QueueFullRefused {
            current_depth: 2,
            max_depth: 2,
        }
    ));

    // SafetyFloor job STILL gets the reserved 3rd slot!
    let r3_floor = pool.reserve(
        &cx,
        &base_req(owner, 4, JobPriorityClass::SafetyFloor),
        || gen_id,
        || false,
    )?;
    assert!(matches!(r3_floor.outcome, EnvelopeOutcome::Admitted { .. }));
    // 4th job (even SafetyFloor) hits hard queue ceiling 3 -> NEVER unbounded queueing!
    let r4_full = pool.reserve(
        &cx,
        &base_req(owner, 5, JobPriorityClass::SafetyFloor),
        || gen_id,
        || false,
    )?;
    assert!(matches!(
        r4_full.outcome,
        EnvelopeOutcome::QueueFullRefused {
            current_depth: 3,
            max_depth: 3,
        }
    ));

    // Pressure abstention: speculative abstains under Elevated; standard abstains under Critical;
    // safety floor still runs under Critical!
    let mut hot_cx = base_cx(gen_id);
    hot_cx.memory_pressure = BufferPressureBand::Elevated;
    let abs_spec = pool.reserve(
        &hot_cx,
        &base_req(owner, 6, JobPriorityClass::SpeculativeAdvisory),
        || gen_id,
        || false,
    )?;
    assert!(matches!(
        abs_spec.outcome,
        EnvelopeOutcome::AbstainedUnderPressure {
            priority: JobPriorityClass::SpeculativeAdvisory,
            ..
        }
    ));

    hot_cx.thermal_pressure = ThermalPressureState::Critical;
    let abs_std = pool.reserve(
        &hot_cx,
        &base_req(owner, 7, JobPriorityClass::StandardDerived),
        || gen_id,
        || false,
    )?;
    assert!(matches!(
        abs_std.outcome,
        EnvelopeOutcome::AbstainedUnderPressure {
            priority: JobPriorityClass::StandardDerived,
            ..
        }
    ));

    // Unsupported capability degrades explicitly without foreign runtime!
    let mut unsup = base_req(owner, 8, JobPriorityClass::SafetyFloor);
    unsup.required_capability = "cuda_fp8_tensorcore_unsupported".to_owned();
    let r_unsup = pool.reserve(&cx, &unsup, || gen_id, || false)?;
    assert!(matches!(
        r_unsup.outcome,
        EnvelopeOutcome::UnsupportedCapability { .. }
    ));

    // Clean up all 3 admitted reservations!
    for rec in [r1, r2, r3_floor] {
        if let EnvelopeOutcome::Admitted { reservation_id, .. } = rec.outcome {
            let _ = pool.cancel_reservation(&cx, reservation_id, owner, || gen_id)?;
        }
    }
    let closed = pool.close(&cx, || gen_id)?;
    assert_eq!(closed.pool_state, EnvelopePoolState::Closed);

    emit_caplog(
        "bounded_queue_safety_floor_and_pressure_abstention_never_flatten",
        "{\"safetyFloorProtected\":true,\"queueCeilingHard\":3,\"pressureAbstentionsDistinct\":true,\"unsupportedExplicit\":true}",
    );
    Ok(())
}

#[test]
fn tile_scratch_binding_runtime_overrun_quarantine_and_closure_gates() -> Result<(), Box<dyn Error>>
{
    let gen_id = Generation::from_u64(5);
    let mut pool = HardResourceEnvelopePool::new(true, gen_id, default_policy())?;
    let owner = BufferOwnerId::new(3, 30)?;
    let cx = base_cx(gen_id);

    // 1. Authority, foreign runtime, runtime download, laboratory digest, and stale gen fail closed!
    let req = base_req(owner, 1, JobPriorityClass::SafetyFloor);
    let mut no_auth = cx.clone();
    no_auth.authorized = false;
    assert!(matches!(
        pool.reserve(&no_auth, &req, || gen_id, || false),
        Err(EnvelopeError::Unauthorized)
    ));
    let mut foreign = cx.clone();
    foreign.foreign_runtime_absent = false;
    assert!(matches!(
        pool.reserve(&foreign, &req, || gen_id, || false),
        Err(EnvelopeError::ForeignRuntimeProhibited)
    ));
    let mut dl = cx.clone();
    dl.runtime_download_disabled = false;
    assert!(matches!(
        pool.reserve(&dl, &req, || gen_id, || false),
        Err(EnvelopeError::RuntimeDownloadProhibited)
    ));
    let mut lab_req = req.clone();
    lab_req.input_root = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xEE; 32]);
    assert!(matches!(
        pool.reserve(&cx, &lab_req, || gen_id, || false),
        Err(EnvelopeError::LaboratoryDigestRefused)
    ));
    assert!(matches!(
        pool.reserve(&cx, &req, || Generation::from_u64(99), || false),
        Err(EnvelopeError::StaleGeneration { .. })
    ));

    // 2. Idempotent replay vs IdempotencyConflict + CacheTilePlan scratch check!
    let r1 = pool.reserve(&cx, &req, || gen_id, || false)?;
    let r1_dup = pool.reserve(&cx, &req, || gen_id, || false)?;
    assert!(matches!(
        r1_dup.outcome,
        EnvelopeOutcome::Admitted {
            idempotent_replay: true,
            ..
        }
    ));
    let mut conflicting = req.clone();
    conflicting.requested.tokens += 1;
    assert!(matches!(
        pool.reserve(&cx, &conflicting, || gen_id, || false),
        Err(EnvelopeError::IdempotencyConflict)
    ));

    let EnvelopeOutcome::Admitted { reservation_id, .. } = r1.outcome else {
        return Err("expected admitted reservation".into());
    };
    let profile = HardwareProfileFact {
        profile_id: "cpu.x86_64.avx2.l1d-32k".to_owned(),
        profile_generation: Generation::from_u64(1),
        arch: "x86_64".to_owned(),
        l1d_bytes: 32 * 1024,
        l2_bytes: 256 * 1024,
        cache_line_bytes: 64,
        simd_lanes: 8,
        max_scratch_bytes: 8 * 1024 * 1024,
    };
    let ok_plan = CacheTilePlan::derive(&profile, 16, 32, 16, DType::F32, 4 * 1024 * 1024)?;
    pool.check_tile_plan_against_reservation(reservation_id, &ok_plan)?;
    let big_plan = CacheTilePlan::derive(&profile, 64, 512, 512, DType::F32, 8 * 1024 * 1024)?;
    assert!(matches!(
        pool.check_tile_plan_against_reservation(reservation_id, &big_plan),
        Err(EnvelopeError::RuntimeEnvelopeOverrun {
            axis: EnvelopeResourceAxis::ScratchBytes,
            ..
        })
    ));

    // 3. Cannot close or rotate generation while reservation is active!
    assert!(matches!(
        pool.close(&cx, || gen_id),
        Err(EnvelopeError::ActiveReservationsOnClose { live_jobs: 1 })
    ));
    assert!(matches!(
        pool.rotate_generation(true, Generation::from_u64(6)),
        Err(EnvelopeError::ActiveReservationsOnClose { live_jobs: 1 })
    ));

    // 4. Indeterminate state blocks new work until explicitly reconciled!
    pool.mark_indeterminate();
    assert!(matches!(
        pool.reserve(
            &cx,
            &base_req(owner, 99, JobPriorityClass::SafetyFloor),
            || gen_id,
            || false
        ),
        Err(EnvelopeError::Indeterminate)
    ));
    pool.reconcile_indeterminate(true, gen_id)?;

    // 5. Runtime overrun on commit releases capacity cleanly AND quarantines pool fail-closed!
    let mut bad_observed = req.requested;
    bad_observed.output_bytes = req.requested.output_bytes + 1;
    assert!(matches!(
        pool.commit_completion(&cx, reservation_id, owner, bad_observed, || gen_id),
        Err(EnvelopeError::RuntimeEnvelopeOverrun {
            axis: EnvelopeResourceAxis::OutputBytes,
            ..
        })
    ));
    assert_eq!(pool.state(), EnvelopePoolState::Quarantined);
    assert!(pool.live_axes().is_all_zero());
    assert_eq!(pool.live_queue_depth(), 0);
    assert!(matches!(
        pool.reserve(
            &cx,
            &base_req(owner, 100, JobPriorityClass::SafetyFloor),
            || gen_id,
            || false
        ),
        Err(EnvelopeError::Quarantined)
    ));

    // Verify receipt tamper detection + secret-free log scan!
    let mut tampered = r1;
    tampered.pool_live_queue_depth = 99;
    assert!(matches!(
        tampered.verify(),
        Err(EnvelopeError::ReceiptTampered)
    ));
    let log_sample = vec![format!(
        "{{\"invariant\":\"MODEL-INV-008\",\"receiptDigest\":\"{}\"}}",
        r1_dup.receipt_digest
    )];
    verify_secret_and_media_free_logs(&log_sample)?;

    emit_caplog(
        "tile_scratch_binding_runtime_overrun_quarantine_and_closure_gates",
        &format!(
            "{{\"receiptDigest\":\"{}\",\"overrunQuarantined\":true,\"zeroResidualCapacity\":true,\"secretFreeLogs\":true}}",
            r1_dup.receipt_digest
        ),
    );
    Ok(())
}
