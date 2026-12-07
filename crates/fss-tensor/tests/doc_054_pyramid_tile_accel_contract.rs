#![forbid(unsafe_code)]
//! Contract, property, differential, privacy, fault, and raw-distribution verification suite for
//! `DOC-054` (`fss-x4a.5.54`): Share frame pyramids, tile for cache, and isolate optional
//! accelerator hosts behind scalar truth.
//!
//! Emits secret-free `CAPLOG` JSONL lines matching `scripts/e2e/doc_054_pyramid_tile_accel.sh`.

use std::error::Error;
use std::time::Instant;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{ContentDigest, Generation};
use fss_tensor::accounting::{
    BufferAccountingLedger, BufferAccountingPolicy, BufferClass, BufferOwnerId, BufferPressureBand,
};
use fss_tensor::canonical::tensor_canonical_digest;
use fss_tensor::dtype::DType;
use fss_tensor::frame_pool::generation_pool::{
    FrameLease, FramePoolPolicy, FramePublishSpec, GenerationFramePool, PixelLayout,
};
use fss_tensor::lineage::{SourceToTensorPipeline, TransformOp};
use fss_tensor::mechanical_sympathy::{BenchmarkDistribution, OperationCostVector};
use fss_tensor::pyramid_accel::{
    AcceleratorHostAttempt, AcceleratorHostBackend, AcceleratorHostDispatchCx,
    AcceleratorHostFault, AcceleratorHostIsolationContract, AcceleratorHostKind,
    AtpImmutableObjectRef, CacheTilePlan, ExecutionRoute, FloatNumericTolerance, FramePyramidSpec,
    HardwareProfileFact, IsolatedAcceleratorJobSpec, IsolatedAcceleratorMediator,
    ModelExecutionOutcome, PackedWeightMatrixF32, PackedWeightMatrixI8, PrivacyViewScope,
    PyramidAccelError, PyramidCacheKey, PyramidLevelSpec, PyramidNormalizeSpec,
    PyramidRedactionMask, SharedFramePyramidStore, ThermalPressureState, compute_decision_digest,
    evaluate_differential_candidate, hash_f32_slice, scalar_bilinear_resize_normalize_rgb,
    scalar_matmul_f32, scalar_quantized_matmul_i8, tiled_bilinear_resize_normalize_rgb,
    tiled_packed_matmul_f32, tiled_packed_quantized_matmul_i8,
};

fn emit_caplog(step: &str, details_json: &str) {
    println!(
        "CAPLOG {{\"schema\":\"fss.caplog.v1\",\"bead\":\"fss-x4a.5.54\",\"req\":\"DOC-054\",\"step\":\"{step}\",\"details\":{details_json}}}"
    );
}

fn synthetic_rgb_frame(width: u32, height: u32, seed: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((width as usize) * (height as usize) * 3);
    for y in 0..height {
        for x in 0..width {
            let r = ((x.wrapping_mul(13) ^ y.wrapping_mul(7)).wrapping_add(u32::from(seed)) % 256)
                as u8;
            let g = ((x.wrapping_mul(5).wrapping_add(y.wrapping_mul(19))
                ^ u32::from(seed).wrapping_mul(3))
                % 256) as u8;
            let b = ((x
                .wrapping_add(y.wrapping_mul(11))
                .wrapping_add(u32::from(seed).wrapping_mul(7)))
                % 256) as u8;
            bytes.push(r);
            bytes.push(g);
            bytes.push(b);
        }
    }
    bytes
}

fn make_pooled_lease(
    width: u32,
    height: u32,
    generation: Generation,
    seed: u8,
) -> Result<(GenerationFramePool, FrameLease), Box<dyn Error>> {
    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;
    let pixels = synthetic_rgb_frame(width, height, seed);
    let pixel_sha256 = ContentDigest::sha256(&pixels);
    let source_span = DecodeSourceSpan {
        source_digest: ContentDigest::sha256(format!("doc054-source-seed-{seed}").as_bytes()),
        byte_start: 0,
        byte_end: pixels.len() as u64,
        unit_ordinal: u64::from(seed),
    };
    let lineage = DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 42,
        leased_generation: generation,
        output_index: 0,
        decode_index: 0,
        width,
        height,
        pixel_format: PixelLayout::Rgb8.as_str(),
        pixel_sha256,
        source_span,
        work_units_charged: pixels.len() as u64,
    };
    let owner = BufferOwnerId::new(1, 42)?;
    let slot = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation,
            width,
            height,
            layout: PixelLayout::Rgb8,
            lineage,
            idempotency_key: u64::from(seed) + 1,
        },
        pixels,
        || generation,
        || false,
    )?;
    let lease = pool.acquire_lease(
        true,
        slot.slot_id,
        BufferOwnerId::new(2, 42)?,
        BufferClass::DecodedFrame,
        || generation,
        || false,
    )?;
    Ok((pool, lease))
}

fn default_pyramid_spec(
    generation: Generation,
    privacy_scope: PrivacyViewScope,
) -> FramePyramidSpec {
    FramePyramidSpec {
        transform_generation: generation,
        numeric_policy_generation: Generation::from_u64(3),
        numeric_policy_digest: ContentDigest::sha256(b"doc054-numeric-policy-v3"),
        privacy_scope,
        normalize: PyramidNormalizeSpec::default(),
        levels: vec![
            PyramidLevelSpec {
                level_index: 0,
                width: 32,
                height: 24,
                chw_layout: false,
            },
            PyramidLevelSpec {
                level_index: 1,
                width: 16,
                height: 12,
                chw_layout: true,
            },
            PyramidLevelSpec {
                level_index: 2,
                width: 8,
                height: 6,
                chw_layout: true,
            },
        ],
    }
}

fn test_hardware_profiles() -> Vec<HardwareProfileFact> {
    vec![
        HardwareProfileFact {
            profile_id: "cpu.x86_64.avx2.l1d-32k".to_owned(),
            profile_generation: Generation::from_u64(10),
            arch: "x86_64".to_owned(),
            l1d_bytes: 32 * 1024,
            l2_bytes: 256 * 1024,
            cache_line_bytes: 64,
            simd_lanes: 8,
            max_scratch_bytes: 8 * 1024 * 1024,
        },
        HardwareProfileFact {
            profile_id: "cpu.apple_m3.neon.l1d-64k".to_owned(),
            profile_generation: Generation::from_u64(11),
            arch: "aarch64".to_owned(),
            l1d_bytes: 64 * 1024,
            l2_bytes: 512 * 1024,
            cache_line_bytes: 128,
            simd_lanes: 4,
            max_scratch_bytes: 8 * 1024 * 1024,
        },
    ]
}

struct MockIsolatedAccelHost {
    id: String,
    kind: AcceleratorHostKind,
    hardware: String,
    generation: String,
    behavior: MockHostBehavior,
}

#[derive(Clone)]
enum MockHostBehavior {
    ExactWithPerturbation {
        values: Vec<f32>,
        shape: Vec<usize>,
        delta: f32,
        wall_ns: u64,
        peak_bytes: u64,
        energy_mj: u64,
        foreign_runtime: bool,
    },
    Fault(AcceleratorHostFault),
}

impl AcceleratorHostBackend for MockIsolatedAccelHost {
    fn backend_id(&self) -> &str {
        &self.id
    }

    fn host_kind(&self) -> AcceleratorHostKind {
        self.kind
    }

    fn run_isolated_job(
        &mut self,
        _spec: &IsolatedAcceleratorJobSpec,
        _cx: &AcceleratorHostDispatchCx,
    ) -> AcceleratorHostAttempt {
        match &self.behavior {
            MockHostBehavior::Fault(f) => AcceleratorHostAttempt::Fault(*f),
            MockHostBehavior::ExactWithPerturbation {
                values,
                shape,
                delta,
                wall_ns,
                peak_bytes,
                energy_mj,
                foreign_runtime,
            } => {
                let perturbed: Vec<f32> = values.iter().map(|&v| v + *delta).collect();
                AcceleratorHostAttempt::Completed {
                    output_shape: shape.clone(),
                    output_values: perturbed,
                    host_generation: self.generation.clone(),
                    hardware_description: self.hardware.clone(),
                    feature_set: vec!["atp-immutable-only".to_owned(), "bounded-job-v1".to_owned()],
                    wall_ns: *wall_ns,
                    peak_bytes: *peak_bytes,
                    work_units: values.len() as u64,
                    copies: 1,
                    allocations: 1,
                    energy_millijoules: *energy_mj,
                    foreign_runtime_present: *foreign_runtime,
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_job_spec(
    job_id: &str,
    target_host_kind: AcceleratorHostKind,
    expected_host_generation: &str,
    plan_digest: ContentDigest,
    input_digest: ContentDigest,
    input_bytes: u64,
    tolerance: FloatNumericTolerance,
    allow_cpu_fallback: bool,
) -> IsolatedAcceleratorJobSpec {
    IsolatedAcceleratorJobSpec {
        job_id: job_id.to_owned(),
        atp_inputs: vec![
            AtpImmutableObjectRef {
                label: "pyramid.level0.tensor".to_owned(),
                object_digest: input_digest,
                size_bytes: input_bytes,
                immutable: true,
                carries_effect_authority: false,
            },
            AtpImmutableObjectRef {
                label: "weights.packed.f32".to_owned(),
                object_digest: ContentDigest::sha256(b"doc054-atp-packed-weights-v1"),
                size_bytes: 4096,
                immutable: true,
                carries_effect_authority: false,
            },
        ],
        model_package_root: ContentDigest::sha256(b"doc054-model-package-root-v1"),
        activation_generation: ContentDigest::sha256(b"doc054-activation-gen-v1"),
        preprocess_program: ContentDigest::sha256(b"doc054-preprocess-pyramid-v1"),
        postprocess_program: ContentDigest::sha256(b"doc054-postprocess-argmax-v1"),
        operator_registry_generation: ContentDigest::sha256(b"doc054-op-registry-v1"),
        execution_plan_digest: plan_digest,
        target_host_kind,
        expected_host_generation: expected_host_generation.to_owned(),
        tolerance,
        cost_budget: OperationCostVector {
            bytes_read: 1_000_000,
            bytes_written: 1_000_000,
            copies: 4,
            allocations: 8,
            peak_resident_bytes: 8 * 1024 * 1024,
            max_queue_depth: 8,
            lock_acquisitions: 0,
            io_syscalls: 0,
            cpu_micros: 100_000,
            accelerator_micros: 100_000,
            energy_millijoules: 5_000,
            model_graph_work_units: 1_000_000,
            tokens: 0,
            privacy_exposure_bps: 0,
            operator_burden_ms: 0,
        },
        allow_cpu_fallback,
    }
}

fn make_dispatch_cx(gen_id: Generation) -> AcceleratorHostDispatchCx {
    AcceleratorHostDispatchCx {
        authorized: true,
        capability_digest: ContentDigest::sha256(b"doc054-accel-dispatch-cap-v1"),
        leased_generation: gen_id,
        max_queue_depth: 4,
        current_queue_depth: 0,
        max_input_bytes: 16 * 1024 * 1024,
        max_output_bytes: 16 * 1024 * 1024,
        max_peak_bytes: 32 * 1024 * 1024,
        max_work_units: 10_000_000,
        deadline_ns: 50_000_000,
        thermal_pressure: ThermalPressureState::Nominal,
        isolation: AcceleratorHostIsolationContract::strict(),
    }
}

#[test]
fn pyramid_sharing_equivalence_views_strides_lineage_and_amortization() -> Result<(), Box<dyn Error>>
{
    let generation = Generation::from_u64(5);
    let (_pool, lease) = make_pooled_lease(64, 48, generation, 17)?;
    let privacy = PrivacyViewScope {
        privacy_policy_digest: ContentDigest::sha256(b"privacy-policy-frontyard-v1"),
        compartment_id: 101,
        redaction_masks: vec![PyramidRedactionMask {
            x: 8,
            y: 4,
            width: 16,
            height: 12,
            fill_value: 0,
            policy_id: 77,
        }],
    };
    let spec = default_pyramid_spec(generation, privacy.clone());

    let mut store = SharedFramePyramidStore::new(generation, 8, 8 * 1024 * 1024)?;
    assert!(!store.may_claim_canonical_truth());
    assert!(!store.may_claim_source_evidence());

    let mut accounting =
        BufferAccountingLedger::new(true, generation, BufferAccountingPolicy::default())?;

    // Consumer 1 (detector): derives pyramid ONCE.
    let detector_owner = BufferOwnerId::new(10, 42)?;
    let acq1 = store.acquire_or_derive(
        true,
        detector_owner,
        &lease,
        &spec,
        5_000_000,
        BufferPressureBand::Nominal,
        Some(&mut accounting),
        || generation,
        || false,
    )?;
    assert!(!acq1.cache_hit);
    assert!(acq1.work_units_executed > 0);
    assert!(acq1.bytes_allocated > 0);
    assert!(!acq1.pyramid.may_claim_source_evidence());

    // Consumer 2 (tracker) & Consumer 3 (segmenter): cache hits with ZERO redundant work/bytes!
    let tracker_owner = BufferOwnerId::new(11, 42)?;
    let acq2 = store.acquire_or_derive(
        true,
        tracker_owner,
        &lease,
        &spec,
        5_000_000,
        BufferPressureBand::Nominal,
        Some(&mut accounting),
        || generation,
        || false,
    )?;
    assert!(acq2.cache_hit);
    assert_eq!(acq2.work_units_executed, 0);
    assert_eq!(acq2.bytes_allocated, 0);
    assert_eq!(acq1.pyramid.pyramid_digest(), acq2.pyramid.pyramid_digest());

    // Verify exact shared StorageId across consumers + zero-copy ROI strided views!
    let det_v0 = acq1
        .pyramid
        .level_view(0, detector_owner, &privacy, generation)?;
    let trk_v0 = acq2
        .pyramid
        .level_view(0, tracker_owner, &privacy, generation)?;
    assert_eq!(det_v0.storage_id(), trk_v0.storage_id());
    assert!(!det_v0.may_claim_source_evidence());
    assert!(det_v0.is_contiguous());

    let roi = det_v0.sub_roi_view(4, 2, 10, 6, generation, privacy.digest())?;
    assert_eq!(roi.storage_id(), det_v0.storage_id());
    assert_eq!(roi.shape().dims(), &[6, 10, 3]);
    assert!(!roi.is_contiguous()); // Horizontal sub-ROI preserves original row stride!
    let full_px = det_v0.read_f32_at(&[3, 7, 1], generation, privacy.digest())?;
    let roi_px = roi.read_f32_at(&[1, 3, 1], generation, privacy.digest())?;
    assert_eq!(full_px.to_bits(), roi_px.to_bits());

    // Verify CHW level 1 ROI view & redaction back-projection transparency!
    let det_v1 = acq1
        .pyramid
        .level_view(1, detector_owner, &privacy, generation)?;
    let roi_v1 = det_v1.sub_roi_view(2, 1, 6, 4, generation, privacy.digest())?;
    assert_eq!(roi_v1.shape().dims(), &[3, 4, 6]);
    let bp_redacted = roi_v1.backproject_pixel(1, 0, generation, privacy.digest())?;
    assert!(bp_redacted.intersects_redaction);
    assert_eq!(bp_redacted.covering_redaction_count, 1);

    // Property: pyramid equivalence vs direct independent FSS-120 replay on EVERY level!
    let verified_count = acq1.pyramid.verify_all_levels_against_lease(
        true,
        &lease,
        5_000_000,
        || generation,
        || false,
    )?;
    assert_eq!(verified_count, 3);

    // Independently execute level 0 via direct SourceToTensorPipeline and assert bit-identity.
    let mut direct_pipe = SourceToTensorPipeline::new(true, 5_000_000)?;
    let (direct_t0, _direct_r0) = direct_pipe.execute(
        true,
        detector_owner,
        &lease,
        &[
            TransformOp::ExtractRgbPlane,
            TransformOp::RedactMask {
                x: 8,
                y: 4,
                width: 16,
                height: 12,
                fill_value: 0,
                policy_id: 77,
            },
            TransformOp::ResizeNearest {
                dst_width: 32,
                dst_height: 24,
            },
            TransformOp::NormalizeToF32 {
                scale_num: 1,
                scale_den: 255,
                offset_num: 0,
                offset_den: 1,
            },
        ],
        || generation,
        || false,
    )?;
    assert_eq!(
        tensor_canonical_digest(&direct_t0)?,
        acq1.pyramid.levels()[0].tensor_digest()
    );

    emit_caplog(
        "pyramid_sharing_equivalence_views_strides_lineage_and_amortization",
        &format!(
            "{{\"pyramidDigest\":\"{}\",\"levels\":{},\"derivations\":{},\"cacheHits\":{},\"workSaved\":{},\"bytesSaved\":{},\"sharedStorageId\":{}}}",
            acq1.pyramid.pyramid_digest(),
            verified_count,
            store.derivation_count(),
            store.cache_hit_count(),
            store.amortized_work_units_saved(),
            store.amortized_bytes_saved(),
            det_v0.storage_id().0
        ),
    );
    Ok(())
}

#[test]
fn pyramid_privacy_noninterference_and_generation_fencing() -> Result<(), Box<dyn Error>> {
    let generation = Generation::from_u64(7);
    let (_pool, lease) = make_pooled_lease(48, 32, generation, 29)?;

    let scope_a = PrivacyViewScope {
        privacy_policy_digest: ContentDigest::sha256(b"privacy-policy-operator-redacted"),
        compartment_id: 201,
        redaction_masks: vec![PyramidRedactionMask {
            x: 0,
            y: 0,
            width: 24,
            height: 16,
            fill_value: 0,
            policy_id: 501,
        }],
    };
    let scope_b = PrivacyViewScope {
        privacy_policy_digest: ContentDigest::sha256(b"privacy-policy-owner-unmasked"),
        compartment_id: 202,
        redaction_masks: vec![],
    };

    let spec_a = default_pyramid_spec(generation, scope_a.clone());
    let spec_b = default_pyramid_spec(generation, scope_b.clone());
    let key_a = PyramidCacheKey::derive(&lease, &spec_a)?;
    let key_b = PyramidCacheKey::derive(&lease, &spec_b)?;
    assert_ne!(key_a.digest(), key_b.digest());

    let mut store = SharedFramePyramidStore::new(generation, 8, 8 * 1024 * 1024)?;
    let owner = BufferOwnerId::new(1, 42)?;
    let acq_a = store.acquire_or_derive(
        true,
        owner,
        &lease,
        &spec_a,
        5_000_000,
        BufferPressureBand::Nominal,
        None,
        || generation,
        || false,
    )?;
    let acq_b = store.acquire_or_derive(
        true,
        owner,
        &lease,
        &spec_b,
        5_000_000,
        BufferPressureBand::Nominal,
        None,
        || generation,
        || false,
    )?;
    // Privacy noninterference: scope B MUST miss scope A's cached pyramid and allocate distinct storage!
    assert!(!acq_b.cache_hit);
    assert_ne!(
        acq_a.pyramid.pyramid_digest(),
        acq_b.pyramid.pyramid_digest()
    );
    assert_ne!(
        acq_a.pyramid.levels()[0].storage_id(),
        acq_b.pyramid.levels()[0].storage_id()
    );

    // Scope B consumer attempting to open a view on Scope A's pyramid fails closed!
    let cross_view = acq_a.pyramid.level_view(0, owner, &scope_b, generation);
    assert!(matches!(
        cross_view,
        Err(PyramidAccelError::PrivacyBoundaryViolation)
    ));

    // Even holding an already-issued Scope A view, reading with Scope B digest fails closed!
    let view_a = acq_a.pyramid.level_view(0, owner, &scope_a, generation)?;
    assert!(matches!(
        view_a.read_f32_at(&[0, 0, 0], generation, scope_b.digest()),
        Err(PyramidAccelError::PrivacyBoundaryViolation)
    ));

    // Generation drift fails closed on both existing views and cache lookups (evicting stale entries)!
    let next_gen = Generation::from_u64(8);
    assert!(matches!(
        view_a.read_f32_at(&[0, 0, 0], next_gen, scope_a.digest()),
        Err(PyramidAccelError::StaleGeneration { .. })
    ));
    assert!(matches!(
        store.acquire_or_derive(
            true,
            owner,
            &lease,
            &spec_a,
            5_000_000,
            BufferPressureBand::Nominal,
            None,
            || next_gen,
            || false,
        ),
        Err(PyramidAccelError::StaleGeneration { .. })
    ));
    assert_eq!(store.live_pyramid_count(), 0);
    assert_eq!(store.live_cached_bytes(), 0);

    // Critical pressure refuses new cache admission fail-closed!
    store.rotate_generation(next_gen)?;
    let (_pool2, lease2) = make_pooled_lease(48, 32, next_gen, 29)?;
    let spec_next = default_pyramid_spec(next_gen, scope_a);
    assert!(matches!(
        store.acquire_or_derive(
            true,
            owner,
            &lease2,
            &spec_next,
            5_000_000,
            BufferPressureBand::Critical,
            None,
            || next_gen,
            || false,
        ),
        Err(PyramidAccelError::Sympathy(_))
    ));

    emit_caplog(
        "pyramid_privacy_noninterference_and_generation_fencing",
        &format!(
            "{{\"keyA\":\"{}\",\"keyB\":\"{}\",\"staleEvictedCount\":{},\"criticalPressureRefused\":true}}",
            key_a.digest(),
            key_b.digest(),
            store.live_pyramid_count()
        ),
    );
    Ok(())
}

#[test]
fn cache_shaped_tiling_packed_layouts_and_scalar_differential_gate() -> Result<(), Box<dyn Error>> {
    let profiles = test_hardware_profiles();
    let shapes = [(1, 1, 1), (4, 8, 8), (7, 33, 19), (25, 41, 31)];
    let mut verified_cases = 0u32;

    for profile in &profiles {
        for &(m, k, n) in &shapes {
            // F32 packed tiled vs scalar oracle.
            let plan_f32 = CacheTilePlan::derive(profile, m, k, n, DType::F32, 4 * 1024 * 1024)?;
            let a: Vec<f32> = (0..m * k)
                .map(|i| (((i * 19 + 5) % 23) as f32 - 11.0) * 0.125)
                .collect();
            let b: Vec<f32> = (0..k * n)
                .map(|i| (((i * 29 + 3) % 19) as f32 - 9.0) * 0.25)
                .collect();
            let packed_b = PackedWeightMatrixF32::pack(&b, &plan_f32)?;
            let scalar_out = scalar_matmul_f32(&a, &b, m, k, n, || false)?;
            let tiled_out = tiled_packed_matmul_f32(&a, &packed_b, &plan_f32, || false)?;
            let cmp = evaluate_differential_candidate(
                &[m, n],
                &scalar_out,
                &[m, n],
                &tiled_out,
                FloatNumericTolerance::bit_exact(),
            )?;
            assert!(cmp.admitted);
            assert_eq!(cmp.oracle_output_digest, cmp.candidate_output_digest);
            assert_eq!(cmp.oracle_decision_digest, cmp.candidate_decision_digest);
            verified_cases += 1;

            // INT8 quantized packed tiled vs scalar oracle.
            let plan_i8 = CacheTilePlan::derive(profile, m, k, n, DType::I8, 4 * 1024 * 1024)?;
            let a_q: Vec<i8> = (0..m * k)
                .map(|i| ((i as i32 * 7) % 120 - 60) as i8)
                .collect();
            let b_q: Vec<i8> = (0..k * n)
                .map(|i| ((i as i32 * 11) % 120 - 60) as i8)
                .collect();
            let packed_bq = PackedWeightMatrixI8::pack(&b_q, &plan_i8)?;
            let q_scalar =
                scalar_quantized_matmul_i8(&a_q, 0.03125, -4, &b_q, 0.015625, 3, m, k, n, || {
                    false
                })?;
            let q_tiled = tiled_packed_quantized_matmul_i8(
                &a_q,
                0.03125,
                -4,
                &packed_bq,
                0.015625,
                3,
                &plan_i8,
                || false,
            )?;
            let q_cmp = evaluate_differential_candidate(
                &[m, n],
                &q_scalar,
                &[m, n],
                &q_tiled,
                FloatNumericTolerance::bit_exact(),
            )?;
            assert!(q_cmp.admitted);
            assert_eq!(q_cmp.oracle_output_digest, q_cmp.candidate_output_digest);
            verified_cases += 1;
        }
    }

    // Scratch OOM guard refuses oversized tile plan BEFORE allocation/execution!
    let oom_plan = CacheTilePlan::derive(&profiles[0], 64, 512, 512, DType::F32, 1024);
    assert!(matches!(
        oom_plan,
        Err(PyramidAccelError::BudgetExceeded {
            axis: "tile_scratch_bytes",
            ..
        })
    ));

    // Edge-pixel bilinear resize tiled vs scalar oracle across odd/tiny shapes.
    let norm = PyramidNormalizeSpec::default();
    for &(sw, sh, dw, dh) in &[(1, 1, 1, 1), (5, 3, 9, 7), (31, 19, 13, 11)] {
        let rgb = synthetic_rgb_frame(sw as u32, sh as u32, 9);
        let s = scalar_bilinear_resize_normalize_rgb(&rgb, sw, sh, dw, dh, norm)?;
        let t = tiled_bilinear_resize_normalize_rgb(&rgb, sw, sh, dw, dh, norm, 5, 4)?;
        let cmp = evaluate_differential_candidate(
            &[dh, dw, 3],
            &s,
            &[dh, dw, 3],
            &t,
            FloatNumericTolerance::bit_exact(),
        )?;
        assert!(cmp.admitted);
        assert_eq!(cmp.oracle_output_digest, cmp.candidate_output_digest);
        verified_cases += 1;
    }

    // Failed candidate kernel recorded as immutable INACTIVE negative evidence!
    let mut mediator = IsolatedAcceleratorMediator::new();
    let bad_plan = CacheTilePlan::derive(&profiles[0], 4, 4, 4, DType::F32, 1024 * 1024)?;
    let scalar_ref = vec![0.1_f32, 0.9, 0.2, 0.3];
    let bad_cand = vec![0.95_f32, 0.1, 0.2, 0.3];
    let bad_cmp = evaluate_differential_candidate(
        &[1, 4],
        &scalar_ref,
        &[1, 4],
        &bad_cand,
        FloatNumericTolerance {
            max_abs_diff: 1e-3,
            max_rel_diff: 1e-3,
            require_same_decision_digest: true,
            allow_matching_non_finite: false,
        },
    )?;
    assert!(!bad_cmp.admitted);
    let neg = mediator.record_failed_kernel_candidate(
        "candidate.broken_simd_v0",
        AcceleratorHostKind::CpuTiledPackedSimd,
        bad_plan.plan_digest,
        &bad_cmp,
    );
    assert!(!neg.active);
    assert!(!neg.promoted);
    assert_eq!(mediator.inactive_negative_evidence().len(), 1);

    emit_caplog(
        "cache_shaped_tiling_packed_layouts_and_scalar_differential_gate",
        &format!(
            "{{\"verifiedCases\":{},\"oomGuarded\":true,\"inactiveNegativeEvidenceDigest\":\"{}\"}}",
            verified_cases, neg.evidence_digest
        ),
    );
    Ok(())
}

#[test]
fn isolated_apple_and_nvidia_hosts_admit_within_tolerance_with_schema_receipts()
-> Result<(), Box<dyn Error>> {
    let gen_id = Generation::from_u64(12);
    let profile = &test_hardware_profiles()[0];
    let (m, k, n) = (16, 32, 16);
    let plan = CacheTilePlan::derive(profile, m, k, n, DType::F32, 4 * 1024 * 1024)?;
    let a: Vec<f32> = (0..m * k)
        .map(|i| (((i * 11 + 7) % 17) as f32 - 8.0) * 0.125)
        .collect();
    let b: Vec<f32> = (0..k * n)
        .map(|i| (((i * 23 + 3) % 13) as f32 - 6.0) * 0.25)
        .collect();
    let scalar_truth = scalar_matmul_f32(&a, &b, m, k, n, || false)?;
    let input_digest = hash_f32_slice(&[m, k], &a);
    let tolerance = FloatNumericTolerance {
        max_abs_diff: 1e-4,
        max_rel_diff: 1e-3,
        require_same_decision_digest: true,
        allow_matching_non_finite: false,
    };

    let mut mediator = IsolatedAcceleratorMediator::new();
    let cx = make_dispatch_cx(gen_id);

    // 1. Isolated Apple Metal host within tolerance -> Admitted + same decision digest!
    let mut apple_host = MockIsolatedAccelHost {
        id: "apple-metal-host-01".to_owned(),
        kind: AcceleratorHostKind::AppleMetalIsolated,
        hardware: "apple-m3-max-metal3-isolated".to_owned(),
        generation: "gen:apple-metal-v1".to_owned(),
        behavior: MockHostBehavior::ExactWithPerturbation {
            values: scalar_truth.clone(),
            shape: vec![m, n],
            delta: 1e-5,
            wall_ns: 45_000,
            peak_bytes: 512 * 1024,
            energy_mj: 12,
            foreign_runtime: false,
        },
    };
    let apple_spec = make_job_spec(
        "job-apple-metal-nominal-001",
        AcceleratorHostKind::AppleMetalIsolated,
        "gen:apple-metal-v1",
        plan.plan_digest,
        input_digest,
        (a.len() * 4) as u64,
        tolerance,
        true,
    );
    let apple_res = mediator.execute(
        &apple_spec,
        &cx,
        &mut apple_host,
        true,
        None,
        || gen_id,
        || false,
        |_| Ok((scalar_truth.clone(), vec![m, n], 180_000)),
    )?;
    apple_res.receipt.verify()?;
    assert_eq!(apple_res.receipt.outcome, ModelExecutionOutcome::Ok);
    assert_eq!(apple_res.receipt.route, ExecutionRoute::AcceleratorAdmitted);
    assert!(apple_res.receipt.foreign_runtime_absent);
    assert!(!apple_res.receipt.grants_effect_authority);
    assert!(!apple_res.receipt.may_claim_source_evidence());
    assert_eq!(
        apple_res.receipt.decision_path_digest,
        compute_decision_digest(&[m, n], &scalar_truth)
    );
    let apple_json = apple_res.receipt.to_schema_json();
    assert!(apple_json.contains("\"schema\":\"fss.model_execution_receipt.v1\""));
    assert!(apple_json.contains("\"outcome\":\"ok\""));
    println!("RECEIPT_JSON {apple_json}");

    // 2. Isolated NVIDIA CUDA host within tolerance -> Admitted + identical decision digest!
    let mut nvidia_host = MockIsolatedAccelHost {
        id: "nvidia-cuda-host-01".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        hardware: "nvidia-rtx4090-cuda12.4-isolated".to_owned(),
        generation: "gen:nvidia-cuda-v1".to_owned(),
        behavior: MockHostBehavior::ExactWithPerturbation {
            values: scalar_truth.clone(),
            shape: vec![m, n],
            delta: -1e-5,
            wall_ns: 32_000,
            peak_bytes: 512 * 1024,
            energy_mj: 24,
            foreign_runtime: false,
        },
    };
    let nvidia_spec = make_job_spec(
        "job-nvidia-cuda-nominal-001",
        AcceleratorHostKind::NvidiaCudaIsolated,
        "gen:nvidia-cuda-v1",
        plan.plan_digest,
        input_digest,
        (a.len() * 4) as u64,
        tolerance,
        true,
    );
    let nvidia_res = mediator.execute(
        &nvidia_spec,
        &cx,
        &mut nvidia_host,
        true,
        None,
        || gen_id,
        || false,
        |_| Ok((scalar_truth.clone(), vec![m, n], 180_000)),
    )?;
    nvidia_res.receipt.verify()?;
    assert_eq!(
        nvidia_res.receipt.route,
        ExecutionRoute::AcceleratorAdmitted
    );
    assert_eq!(
        apple_res.receipt.decision_path_digest,
        nvidia_res.receipt.decision_path_digest
    );

    // Tampering with receipt digest fails verification!
    let mut tampered = nvidia_res.receipt.clone();
    tampered.usage.wall_ns = 1;
    assert!(matches!(
        tampered.verify(),
        Err(PyramidAccelError::ReceiptTampered)
    ));

    emit_caplog(
        "isolated_apple_and_nvidia_hosts_admit_within_tolerance_with_schema_receipts",
        &format!(
            "{{\"appleReceipt\":\"{}\",\"nvidiaReceipt\":\"{}\",\"sharedDecisionDigest\":\"{}\",\"foreignRuntimeAbsent\":true}}",
            apple_res.receipt.receipt_digest,
            nvidia_res.receipt.receipt_digest,
            apple_res.receipt.decision_path_digest
        ),
    );
    Ok(())
}

#[test]
fn accelerator_fault_matrix_quarantine_authority_and_cancellation_drain()
-> Result<(), Box<dyn Error>> {
    let gen_id = Generation::from_u64(20);
    let profile = &test_hardware_profiles()[0];
    let plan = CacheTilePlan::derive(profile, 8, 8, 8, DType::F32, 1024 * 1024)?;
    let scalar_truth: Vec<f32> = (0..64).map(|i| (i as f32) * 0.125 + 1.0).collect();
    let input_digest = ContentDigest::sha256(b"doc054-fault-matrix-input");
    let tol = FloatNumericTolerance {
        max_abs_diff: 1e-4,
        max_rel_diff: 1e-3,
        require_same_decision_digest: true,
        allow_matching_non_finite: false,
    };

    // 1. Authority smuggling attempts fail closed BEFORE dispatch!
    let mut mediator = IsolatedAcceleratorMediator::new();
    let base_spec = make_job_spec(
        "job-authority-check",
        AcceleratorHostKind::NvidiaCudaIsolated,
        "gen:nvidia-v1",
        plan.plan_digest,
        input_digest,
        256,
        tol,
        true,
    );
    let mut dummy_host = MockIsolatedAccelHost {
        id: "nvidia-auth-test".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        hardware: "nvidia".to_owned(),
        generation: "gen:nvidia-v1".to_owned(),
        behavior: MockHostBehavior::Fault(AcceleratorHostFault::Unavailable),
    };
    let forbidden_cases = [
        AcceleratorHostIsolationContract {
            has_secrets: true,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            has_vendor_accounts: true,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            can_mutate_canonical_storage: true,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            grants_effect_authority: true,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            allows_runtime_weight_download: true,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            foreign_runtime_in_production_closure: true,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            atp_immutable_objects_only: false,
            ..AcceleratorHostIsolationContract::strict()
        },
        AcceleratorHostIsolationContract {
            cpu_scalar_truth_independent: false,
            ..AcceleratorHostIsolationContract::strict()
        },
    ];
    for bad_iso in forbidden_cases {
        let mut bad_cx = make_dispatch_cx(gen_id);
        bad_cx.isolation = bad_iso;
        assert!(matches!(
            mediator.execute(
                &base_spec,
                &bad_cx,
                &mut dummy_host,
                true,
                None,
                || gen_id,
                || false,
                |_| Ok((scalar_truth.clone(), vec![8, 8], 10_000)),
            ),
            Err(PyramidAccelError::ForbiddenAuthorityBoundary(_))
        ));
    }

    // ATP ref carrying effect authority fails closed!
    let mut bad_atp_spec = base_spec.clone();
    bad_atp_spec.atp_inputs[0].carries_effect_authority = true;
    assert!(matches!(
        mediator.execute(
            &bad_atp_spec,
            &make_dispatch_cx(gen_id),
            &mut dummy_host,
            true,
            None,
            || gen_id,
            || false,
            |_| Ok((scalar_truth.clone(), vec![8, 8], 10_000)),
        ),
        Err(PyramidAccelError::ForbiddenAuthorityBoundary(_))
    ));

    // 2. OOM, HangTimeout, HostCrash, Unavailable, IncompatibleHardware, QueueFull, ThermalPressure
    //    all fall back cleanly to CPU scalar truth with explicit non-silent route receipts!
    let transient_faults = [
        AcceleratorHostFault::Oom,
        AcceleratorHostFault::HangTimeout,
        AcceleratorHostFault::HostCrash,
        AcceleratorHostFault::Unavailable,
        AcceleratorHostFault::IncompatibleHardware,
    ];
    for (idx, fault) in transient_faults.into_iter().enumerate() {
        let mut host = MockIsolatedAccelHost {
            id: format!("host-fault-{idx}"),
            kind: AcceleratorHostKind::NvidiaCudaIsolated,
            hardware: "nvidia-isolated".to_owned(),
            generation: "gen:nvidia-v1".to_owned(),
            behavior: MockHostBehavior::Fault(fault),
        };
        let res = mediator.execute(
            &base_spec,
            &make_dispatch_cx(gen_id),
            &mut host,
            true,
            None,
            || gen_id,
            || false,
            |_| Ok((scalar_truth.clone(), vec![8, 8], 40_000)),
        )?;
        res.receipt.verify()?;
        assert_eq!(
            res.receipt.route,
            ExecutionRoute::CpuScalarFallback { reason: fault }
        );
        assert_eq!(res.values, scalar_truth);
    }

    // Explicit degradation when allow_cpu_fallback == false and hardware unavailable!
    let degrade_spec = make_job_spec(
        "job-explicit-degrade",
        AcceleratorHostKind::AppleMetalIsolated,
        "gen:apple-v1",
        plan.plan_digest,
        input_digest,
        256,
        tol,
        false,
    );
    let degraded = mediator.execute(
        &degrade_spec,
        &make_dispatch_cx(gen_id),
        &mut dummy_host,
        true,
        None,
        || gen_id,
        || false,
        |_| Ok((scalar_truth.clone(), vec![8, 8], 40_000)),
    )?;
    assert_eq!(degraded.receipt.outcome, ModelExecutionOutcome::Error);
    assert!(degraded.values.is_empty());
    assert!(degraded.receipt.output_root.is_none());
    assert_eq!(
        degraded.receipt.route,
        ExecutionRoute::DegradedExplicitly {
            reason: AcceleratorHostFault::Unavailable
        }
    );

    // Thermal pressure downgrades to CPU scalar floor!
    let mut hot_cx = make_dispatch_cx(gen_id);
    hot_cx.thermal_pressure = ThermalPressureState::Critical;
    let hot_res = mediator.execute(
        &base_spec,
        &hot_cx,
        &mut dummy_host,
        true,
        None,
        || gen_id,
        || false,
        |_| Ok((scalar_truth.clone(), vec![8, 8], 40_000)),
    )?;
    assert_eq!(
        hot_res.receipt.route,
        ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::ThermalPressure
        }
    );

    // Cooperative cancellation drains cleanly with zero partial tensors!
    let cancelled = mediator.execute(
        &base_spec,
        &make_dispatch_cx(gen_id),
        &mut dummy_host,
        true,
        None,
        || gen_id,
        || true,
        |_| Ok((scalar_truth.clone(), vec![8, 8], 40_000)),
    )?;
    assert_eq!(cancelled.receipt.outcome, ModelExecutionOutcome::Cancelled);
    assert_eq!(cancelled.receipt.route, ExecutionRoute::Cancelled);
    assert!(cancelled.values.is_empty());
    assert!(cancelled.receipt.output_root.is_none());

    // Divergent numeric candidate AND foreign-runtime host get quarantined + retained as INACTIVE negative evidence!
    let mut drift_host = MockIsolatedAccelHost {
        id: "nvidia-drifting-candidate".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        hardware: "nvidia-isolated".to_owned(),
        generation: "gen:nvidia-v1".to_owned(),
        behavior: MockHostBehavior::ExactWithPerturbation {
            values: scalar_truth.clone(),
            shape: vec![8, 8],
            delta: 0.25,
            wall_ns: 20_000,
            peak_bytes: 65_536,
            energy_mj: 5,
            foreign_runtime: false,
        },
    };
    let drift_res = mediator.execute(
        &base_spec,
        &make_dispatch_cx(gen_id),
        &mut drift_host,
        true,
        None,
        || gen_id,
        || false,
        |_| Ok((scalar_truth.clone(), vec![8, 8], 40_000)),
    )?;
    assert!(mediator.is_host_quarantined("nvidia-drifting-candidate"));
    assert_eq!(
        drift_res.receipt.route,
        ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::NumericOrDecisionDivergence
        }
    );
    assert_eq!(drift_res.values, scalar_truth);

    let mut foreign_host = MockIsolatedAccelHost {
        id: "host-foreign-runtime-smuggler".to_owned(),
        kind: AcceleratorHostKind::NvidiaCudaIsolated,
        hardware: "nvidia-isolated".to_owned(),
        generation: "gen:nvidia-v1".to_owned(),
        behavior: MockHostBehavior::ExactWithPerturbation {
            values: scalar_truth.clone(),
            shape: vec![8, 8],
            delta: 0.0,
            wall_ns: 20_000,
            peak_bytes: 65_536,
            energy_mj: 5,
            foreign_runtime: true,
        },
    };
    let foreign_res = mediator.execute(
        &base_spec,
        &make_dispatch_cx(gen_id),
        &mut foreign_host,
        true,
        None,
        || gen_id,
        || false,
        |_| Ok((scalar_truth.clone(), vec![8, 8], 40_000)),
    )?;
    assert!(mediator.is_host_quarantined("host-foreign-runtime-smuggler"));
    assert_eq!(
        foreign_res.receipt.route,
        ExecutionRoute::CpuScalarFallback {
            reason: AcceleratorHostFault::ForeignRuntimeDetected
        }
    );
    assert!(mediator.inactive_negative_evidence().len() >= 2);
    assert!(
        mediator
            .inactive_negative_evidence()
            .iter()
            .all(|e| !e.active && !e.promoted)
    );

    emit_caplog(
        "accelerator_fault_matrix_quarantine_authority_and_cancellation_drain",
        &format!(
            "{{\"authorityChecksRefused\":9,\"faultsVerified\":8,\"quarantinedEvidenceCount\":{},\"cancellationClean\":true}}",
            mediator.inactive_negative_evidence().len()
        ),
    );
    Ok(())
}

#[test]
fn live_raw_distribution_scalar_vs_tiled_and_shared_pyramid_benchmark() -> Result<(), Box<dyn Error>>
{
    let profile = &test_hardware_profiles()[0];
    let (m, k, n) = (32, 64, 32);
    let plan = CacheTilePlan::derive(profile, m, k, n, DType::F32, 4 * 1024 * 1024)?;
    let a: Vec<f32> = (0..m * k)
        .map(|i| (((i * 17 + 3) % 29) as f32 - 14.0) * 0.0625)
        .collect();
    let b: Vec<f32> = (0..k * n)
        .map(|i| (((i * 31 + 1) % 23) as f32 - 11.0) * 0.0625)
        .collect();
    let packed = PackedWeightMatrixF32::pack(&b, &plan)?;

    let mut scalar_samples_us = Vec::with_capacity(16);
    let mut tiled_samples_us = Vec::with_capacity(16);
    let mut scalar_digest = ContentDigest::sha256(b"init");
    let mut tiled_digest = ContentDigest::sha256(b"init");

    for _ in 0..16 {
        let t0 = Instant::now();
        let s = scalar_matmul_f32(&a, &b, m, k, n, || false)?;
        let elapsed_s = u64::try_from(t0.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        scalar_samples_us.push(elapsed_s);
        scalar_digest = hash_f32_slice(&[m, n], &s);

        let t1 = Instant::now();
        let t = tiled_packed_matmul_f32(&a, &packed, &plan, || false)?;
        let elapsed_t = u64::try_from(t1.elapsed().as_micros())
            .unwrap_or(u64::MAX)
            .max(1);
        tiled_samples_us.push(elapsed_t);
        tiled_digest = hash_f32_slice(&[m, n], &t);
    }
    assert_eq!(scalar_digest, tiled_digest);

    let scalar_dist = BenchmarkDistribution::from_raw_micros(scalar_samples_us)?;
    let tiled_dist = BenchmarkDistribution::from_raw_micros(tiled_samples_us)?;
    assert_eq!(scalar_dist.raw_samples_us.len(), 16);
    assert_eq!(tiled_dist.raw_samples_us.len(), 16);

    emit_caplog(
        "live_raw_distribution_scalar_vs_tiled_and_shared_pyramid_benchmark",
        &format!(
            "{{\"scalarP50Us\":{},\"scalarP95Us\":{},\"scalarMaxUs\":{},\"tiledP50Us\":{},\"tiledP95Us\":{},\"tiledMaxUs\":{},\"packedScratchBytes\":{},\"exactDigestMatch\":true,\"outputDigest\":\"{}\"}}",
            scalar_dist.p50_us,
            scalar_dist.p95_us,
            scalar_dist.max_us,
            tiled_dist.p50_us,
            tiled_dist.p95_us,
            tiled_dist.max_us,
            packed.packed_bytes(),
            tiled_digest
        ),
    );
    Ok(())
}
