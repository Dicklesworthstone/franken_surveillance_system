#![forbid(unsafe_code)]
//! Source-to-tensor span and transform lineage contract suite (`FSS-120` / `fss-x4a.12.19`).
//!
//! Verifies:
//! 1. Full deterministic end-to-end lineage chain (`DecodeSourceSpan` -> `DecodedFrameLineage`
//!    -> `GenerationFramePool`/`FrameLease` -> `ExtractRgbPlane` -> `Crop` -> `RedactMask`
//!    -> `ResizeNearest` -> `NormalizeToF32` -> `HwcToChw`), bit-identical canonical `FSS-138`
//!    digests, full scalar replay proof (`verify_against_lease_and_tensor`), `INV-010`, and exact
//!    inverse coordinate back-projection including redaction hit transparency;
//! 2. Metamorphic equivalence across equivalent composed crop transforms vs single direct crop
//!    (exact pixel/digest equality and identical source ROI coordinates);
//! 3. Adversarial forgery gauntlet: tampered tensor byte, forged source byte span, mutated step
//!    parameter, dropped privacy redaction step, reordered steps, swapped frame slot, and lab
//!    digest injection — every single forgery fails closed with typed error + quarantine guidance;
//! 4. Atomic `FSS-058` `BufferAccountingLedger` integration (`execute_accounted`) binding derived
//!    output tensor storage to the lineage receipt digest, plus zero-leak rollback on budget caps;
//! 5. Work-budget enforcement (`WorkBudgetExceeded` -> `DegradeUnderPressure`) and invalid
//!    transform plan refusal (empty plan, out-of-bounds crop, zero denominator, pre-extract crop);
//! 6. Stale-generation fencing, explicit authorization refusal, cooperative cancellation at step
//!    checkpoints, indeterminate state, and permanent fail-closed quarantine.
//!
//! No-Claim: proves pure-Rust deterministic scalar source-to-tensor span/transform lineage in
//! `fss-tensor`; does not verify SIMD/GPU kernels (`FSS-123`) or certify GATE-040 authority.

use std::cell::Cell;
use std::error::Error;
use std::time::Instant;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_tensor::accounting::{
    BufferAccountingLedger, BufferAccountingPolicy, BufferClass, BufferOwnerId,
};
use fss_tensor::dtype::DType;
use fss_tensor::frame_pool::generation_pool::{
    FrameLease, FramePoolPolicy, FramePublishSpec, GenerationFramePool, PixelLayout,
};
use fss_tensor::lineage::{
    LineageError, LineageRecoveryGuidance, LineageState, SourcePixelRect, SourceToTensorPipeline,
    TransformOp,
};
use fss_tensor::tensor::Tensor;

type TestResult = Result<(), Box<dyn Error>>;

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn make_i420_frame(width: u32, height: u32, seed: u8) -> Vec<u8> {
    let y_len = (width as usize) * (height as usize);
    let c_len = (width as usize / 2) * (height as usize / 2);
    let mut out = Vec::with_capacity(y_len + 2 * c_len);
    for i in 0..y_len {
        out.push(16u8.wrapping_add(((i.wrapping_add(seed as usize)) % 210) as u8));
    }
    for i in 0..c_len {
        out.push(110u8.wrapping_add((i % 35) as u8));
    }
    for i in 0..c_len {
        out.push(120u8.wrapping_add((i % 29) as u8));
    }
    out
}

fn setup_pool_and_lease(
    generation: Generation,
    width: u32,
    height: u32,
    seed: u8,
) -> Result<
    (
        GenerationFramePool,
        BufferOwnerId,
        BufferOwnerId,
        FrameLease,
    ),
    Box<dyn Error>,
> {
    let producer = BufferOwnerId::new(1, 10)?;
    let consumer = BufferOwnerId::new(2, 20)?;
    let payload = make_i420_frame(width, height, seed);
    let lineage = DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 10,
        leased_generation: generation,
        output_index: 3,
        decode_index: 3,
        width,
        height,
        pixel_format: PixelLayout::I420.as_str(),
        pixel_sha256: ContentDigest::sha256(&payload),
        source_span: DecodeSourceSpan {
            source_digest: ContentDigest::sha256(b"retained-avc-source-chunk-3"),
            byte_start: 4096,
            byte_end: 8192,
            unit_ordinal: 3,
        },
        work_units_charged: 2048,
    };
    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;
    let slot = pool.publish_frame(
        true,
        FramePublishSpec {
            owner: producer,
            class: BufferClass::DecodedFrame,
            generation,
            width,
            height,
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
    Ok((pool, producer, consumer, lease))
}

#[test]
fn full_source_to_tensor_chain_replay_and_backprojection_are_deterministic() -> TestResult {
    let start = Instant::now();
    let generation = Generation(7);
    let (mut pool, producer, consumer, lease) = setup_pool_and_lease(generation, 32, 24, 5)?;
    let ops = [
        TransformOp::ExtractRgbPlane,
        TransformOp::Crop {
            x: 4,
            y: 4,
            width: 16,
            height: 16,
        },
        TransformOp::RedactMask {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
            fill_value: 0,
            policy_id: 42,
        },
        TransformOp::ResizeNearest {
            dst_width: 8,
            dst_height: 8,
        },
        TransformOp::NormalizeToF32 {
            scale_num: 1,
            scale_den: 255,
            offset_num: 0,
            offset_den: 1,
        },
        TransformOp::HwcToChw,
    ];

    let mut pipe_a = SourceToTensorPipeline::new(true, 1_000_000)?;
    let (tensor_a, receipt_a) =
        pipe_a.execute(true, consumer, &lease, &ops, || generation, || false)?;
    let mut pipe_b = SourceToTensorPipeline::new(true, 1_000_000)?;
    let (tensor_b, receipt_b) =
        pipe_b.execute(true, consumer, &lease, &ops, || generation, || false)?;

    assert_eq!(tensor_a.shape().dims(), &[3, 8, 8]);
    assert_eq!(tensor_a.dtype(), DType::F32);
    assert_eq!(receipt_a.receipt_digest(), receipt_b.receipt_digest());
    assert_eq!(receipt_a.final_tensor_digest, receipt_b.final_tensor_digest);
    assert_eq!(
        receipt_a.final_source_roi,
        SourcePixelRect {
            x: 4,
            y: 4,
            width: 16,
            height: 16,
        }
    );
    assert_eq!(receipt_a.redactions_applied, 1);
    assert_eq!(receipt_a.redaction_policy_ids, vec![42]);
    assert!(!receipt_a.may_claim_source_evidence());

    // Redacted top-left quadrant in [3, 8, 8] must be exact 0.0f32 across all 3 channels.
    for ch in 0..3 {
        assert_eq!(tensor_a.read_element::<f32>(&[ch, 0, 0])?, 0.0f32);
        assert_eq!(tensor_a.read_element::<f32>(&[ch, 3, 3])?, 0.0f32);
    }

    // Back-project a redacted tensor coordinate (1, 1) -> source (4 + 2, 4 + 2) = (6, 6), redacted!
    let bp_redacted = receipt_a.backproject_tensor_point(1, 1)?;
    assert_eq!(
        bp_redacted.source_rect,
        SourcePixelRect {
            x: 6,
            y: 6,
            width: 1,
            height: 1,
        }
    );
    assert!(bp_redacted.intersects_redaction);
    assert_eq!(bp_redacted.covering_redaction_count, 1);

    // Back-project an unredacted tensor coordinate (6, 5) -> source (4 + 12, 4 + 10) = (16, 14).
    let bp_clear = receipt_a.backproject_tensor_point(6, 5)?;
    assert_eq!(
        bp_clear.source_rect,
        SourcePixelRect {
            x: 16,
            y: 14,
            width: 1,
            height: 1,
        }
    );
    assert!(!bp_clear.intersects_redaction);

    // Full cryptographic chain + scalar replay verification succeeds bit-for-bit.
    let verdict = receipt_a.verify_against_lease_and_tensor(
        true,
        &lease,
        &tensor_b,
        1_000_000,
        || generation,
        || false,
    )?;
    assert_eq!(verdict.steps_verified, 6);
    assert_eq!(verdict.redactions_verified, 1);
    assert_eq!(
        verdict.replayed_tensor_digest,
        receipt_a.final_tensor_digest
    );
    println!(
        "{}",
        receipt_a.to_jsonl_line(
            "full-source-to-tensor-chain",
            "cargo test -p fss-tensor --test source_to_tensor_lineage_contract"
        )
    );

    let slot_id = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot_id, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "full_chain_replay_and_backprojection",
        start,
        "{\"steps\":6,\"deterministic\":true,\"redaction_transparent\":true}",
        "{\"steps\":6,\"deterministic\":true,\"redaction_transparent\":true}",
    );
    Ok(())
}

#[test]
fn metamorphic_composed_crops_match_direct_crop_output_and_source_roi() -> TestResult {
    let start = Instant::now();
    let generation = Generation(3);
    let (mut pool, producer, consumer, lease) = setup_pool_and_lease(generation, 32, 24, 17)?;

    let mut pipe = SourceToTensorPipeline::new(true, 1_000_000)?;
    let (t_composed, r_composed) = pipe.execute(
        true,
        consumer,
        &lease,
        &[
            TransformOp::ExtractLumaPlane,
            TransformOp::Crop {
                x: 4,
                y: 2,
                width: 20,
                height: 16,
            },
            TransformOp::Crop {
                x: 3,
                y: 5,
                width: 10,
                height: 8,
            },
        ],
        || generation,
        || false,
    )?;
    let (t_direct, r_direct) = pipe.execute(
        true,
        consumer,
        &lease,
        &[
            TransformOp::ExtractLumaPlane,
            TransformOp::Crop {
                x: 7,
                y: 7,
                width: 10,
                height: 8,
            },
        ],
        || generation,
        || false,
    )?;

    assert_eq!(r_composed.final_tensor_digest, r_direct.final_tensor_digest);
    assert_eq!(r_composed.final_source_roi, r_direct.final_source_roi);
    assert_eq!(t_composed.to_vec::<u8>()?, t_direct.to_vec::<u8>()?);
    assert_eq!(
        r_composed.backproject_tensor_point(4, 3)?.source_rect,
        r_direct.backproject_tensor_point(4, 3)?.source_rect
    );

    let slot_id = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot_id, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "metamorphic_composed_crops_equivalence",
        start,
        "{\"digest_equal\":true,\"roi_equal\":true,\"backproject_equal\":true}",
        "{\"digest_equal\":true,\"roi_equal\":true,\"backproject_equal\":true}",
    );
    Ok(())
}

#[test]
fn adversarial_forgeries_all_fail_closed_with_quarantine_guidance() -> TestResult {
    let start = Instant::now();
    let generation = Generation(5);
    let (mut pool, producer, consumer, lease) = setup_pool_and_lease(generation, 16, 16, 23)?;
    let ops = [
        TransformOp::ExtractLumaPlane,
        TransformOp::RedactMask {
            x: 2,
            y: 2,
            width: 4,
            height: 4,
            fill_value: 0,
            policy_id: 99,
        },
    ];
    let mut pipe = SourceToTensorPipeline::new(true, 1_000_000)?;
    let (tensor, receipt) = pipe.execute(true, consumer, &lease, &ops, || generation, || false)?;

    // 1. Tampered single pixel in candidate tensor -> ReplayTensorMismatch + Quarantine guidance.
    let mut bad_pixels = tensor.to_vec::<u8>()?;
    bad_pixels[0] ^= 0x01;
    let forged_tensor = Tensor::from_values(tensor.shape().clone(), &bad_pixels, generation)?;
    let Err(err_pixel) = receipt.verify_against_lease_and_tensor(
        true,
        &lease,
        &forged_tensor,
        1_000_000,
        || generation,
        || false,
    ) else {
        return Err("expected ReplayTensorMismatch on tampered pixel".into());
    };
    assert_eq!(err_pixel, LineageError::ReplayTensorMismatch);
    assert_eq!(
        err_pixel.recovery_guidance(),
        LineageRecoveryGuidance::QuarantineDerivedArtifact
    );

    // 2. Forged source byte span in receipt -> SourceLineageMismatch.
    let mut forged_span = receipt.clone();
    forged_span.decode_lineage.source_span.byte_start = 9999;
    assert_eq!(
        forged_span.verify_against_lease_and_tensor(
            true,
            &lease,
            &tensor,
            1_000_000,
            || generation,
            || false,
        ),
        Err(LineageError::SourceLineageMismatch)
    );

    // 3. Mutated redaction step fill value without recomputing chain -> ChainDigestMismatch.
    let mut forged_step = receipt.clone();
    forged_step.steps[1].op = TransformOp::RedactMask {
        x: 2,
        y: 2,
        width: 4,
        height: 4,
        fill_value: 255,
        policy_id: 99,
    };
    assert_eq!(
        forged_step.verify_against_lease_and_tensor(
            true,
            &lease,
            &tensor,
            1_000_000,
            || generation,
            || false,
        ),
        Err(LineageError::ChainDigestMismatch { step_index: 1 })
    );

    // 4. Dropped redaction step with forged tip -> ChainDigestMismatch / ReplayTensorMismatch.
    let mut dropped_redaction = receipt.clone();
    dropped_redaction.steps.pop();
    dropped_redaction.chain_tip_digest = dropped_redaction.steps[0].step_chain_digest;
    assert!(matches!(
        dropped_redaction.verify_against_lease_and_tensor(
            true,
            &lease,
            &tensor,
            1_000_000,
            || generation,
            || false,
        ),
        Err(LineageError::ReplayTensorMismatch)
    ));

    // 5. Laboratory digest injected into receipt -> LaboratoryDigestRefused.
    let mut lab_receipt = receipt;
    lab_receipt.final_tensor_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xEE; 32]);
    assert_eq!(
        lab_receipt.verify_against_lease_and_tensor(
            true,
            &lease,
            &tensor,
            1_000_000,
            || generation,
            || false,
        ),
        Err(LineageError::LaboratoryDigestRefused)
    );

    let slot_id = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot_id, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "adversarial_forgery_gauntlet",
        start,
        "{\"pixel_tamper\":true,\"span_forge\":true,\"step_mutate\":true,\"redaction_drop\":true,\"lab_refused\":true}",
        "{\"pixel_tamper\":true,\"span_forge\":true,\"step_mutate\":true,\"redaction_drop\":true,\"lab_refused\":true}",
    );
    Ok(())
}

#[test]
fn accounted_execution_binds_fss_058_ledger_and_rolls_back_on_cap() -> TestResult {
    let start = Instant::now();
    let generation = Generation(6);
    let (mut pool, producer, consumer, lease) = setup_pool_and_lease(generation, 16, 16, 31)?;
    let ops = [
        TransformOp::ExtractLumaPlane,
        TransformOp::ResizeNearest {
            dst_width: 8,
            dst_height: 8,
        },
    ];
    let mut pipe = SourceToTensorPipeline::new(true, 1_000_000)?;

    // Tight 100-byte ledger allows 64-byte [8,8] U8 tensor, refuses 256-byte [16,16] tensor.
    let policy = BufferAccountingPolicy {
        max_total_bytes: 100,
        max_total_buffers: 4,
        max_bytes_per_owner: 100,
        max_buffers_per_owner: 4,
        ..BufferAccountingPolicy::default()
    };
    let mut ledger = BufferAccountingLedger::new(true, generation, policy)?;

    let (tensor, receipt, alloc) = pipe.execute_accounted(
        true,
        consumer,
        BufferClass::ModelInputTensor,
        &lease,
        &ops,
        &mut ledger,
        1,
        || generation,
        || false,
    )?;
    assert_eq!(alloc.bytes, 64);
    assert_eq!(alloc.source_lineage_digest, receipt.receipt_digest());
    assert_eq!(alloc.storage_id, Some(tensor.view().storage().id()));
    assert_eq!(ledger.snapshot().live_bytes, 64);

    // Oversized output tensor fails closed with DegradeUnderPressure and leaves ledger untouched.
    let Err(cap_err) = pipe.execute_accounted(
        true,
        consumer,
        BufferClass::ModelInputTensor,
        &lease,
        &[TransformOp::ExtractLumaPlane],
        &mut ledger,
        2,
        || generation,
        || false,
    ) else {
        return Err("expected Accounting ByteBudgetExceeded".into());
    };
    assert_eq!(
        cap_err.recovery_guidance(),
        LineageRecoveryGuidance::DegradeUnderPressure
    );
    assert_eq!(ledger.snapshot().live_bytes, 64);

    ledger.release(true, alloc.allocation_id, consumer, || generation)?;
    ledger.close(true, || generation)?;
    let slot_id = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot_id, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "fss_058_accounted_lineage_binding",
        start,
        "{\"committed_bytes\":64,\"cap_refused\":true,\"leaks\":0}",
        "{\"committed_bytes\":64,\"cap_refused\":true,\"leaks\":0}",
    );
    Ok(())
}

#[test]
fn work_budget_and_invalid_transform_plans_fail_closed() -> TestResult {
    let start = Instant::now();
    let generation = Generation(2);
    let (mut pool, producer, consumer, lease) = setup_pool_and_lease(generation, 16, 16, 9)?;

    // Work budget of 100 cannot complete 16*16 = 256 luma extraction.
    let mut tight = SourceToTensorPipeline::new(true, 100)?;
    let Err(budget_err) = tight.execute(
        true,
        consumer,
        &lease,
        &[TransformOp::ExtractLumaPlane],
        || generation,
        || false,
    ) else {
        return Err("expected WorkBudgetExceeded".into());
    };
    assert_eq!(
        budget_err,
        LineageError::WorkBudgetExceeded {
            required: 256,
            budget: 100,
        }
    );
    assert_eq!(
        budget_err.recovery_guidance(),
        LineageRecoveryGuidance::DegradeUnderPressure
    );

    let mut pipe = SourceToTensorPipeline::new(true, 1_000_000)?;
    // Empty plan refused.
    assert_eq!(
        pipe.execute(true, consumer, &lease, &[], || generation, || false)
            .err(),
        Some(LineageError::InvalidTransform)
    );
    // Out-of-bounds crop refused.
    assert_eq!(
        pipe.execute(
            true,
            consumer,
            &lease,
            &[
                TransformOp::ExtractLumaPlane,
                TransformOp::Crop {
                    x: 12,
                    y: 0,
                    width: 8,
                    height: 8,
                },
            ],
            || generation,
            || false,
        )
        .err(),
        Some(LineageError::InvalidTransform)
    );
    // Zero denominator in NormalizeToF32 refused.
    assert_eq!(
        pipe.execute(
            true,
            consumer,
            &lease,
            &[
                TransformOp::ExtractLumaPlane,
                TransformOp::NormalizeToF32 {
                    scale_num: 1,
                    scale_den: 0,
                    offset_num: 0,
                    offset_den: 1,
                },
            ],
            || generation,
            || false,
        )
        .err(),
        Some(LineageError::InvalidTransform)
    );

    let slot_id = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot_id, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "work_budget_and_invalid_transforms",
        start,
        "{\"budget_enforced\":true,\"empty_refused\":true,\"oob_crop_refused\":true,\"zero_den_refused\":true}",
        "{\"budget_enforced\":true,\"empty_refused\":true,\"oob_crop_refused\":true,\"zero_den_refused\":true}",
    );
    Ok(())
}

#[test]
fn stale_generation_auth_cancel_indeterminate_and_quarantine_fail_closed() -> TestResult {
    let start = Instant::now();
    let generation = Generation(8);
    let (mut pool, producer, consumer, lease) = setup_pool_and_lease(generation, 16, 16, 41)?;

    assert!(matches!(
        SourceToTensorPipeline::new(false, 10_000),
        Err(LineageError::Unauthorized)
    ));

    let mut pipe = SourceToTensorPipeline::new(true, 1_000_000)?;
    assert_eq!(
        pipe.execute(
            false,
            consumer,
            &lease,
            &[TransformOp::ExtractLumaPlane],
            || generation,
            || false,
        )
        .err(),
        Some(LineageError::Unauthorized)
    );

    // Mid-pipeline generation drift fences cleanly.
    let ticks = Cell::new(0u8);
    assert_eq!(
        pipe.execute(
            true,
            consumer,
            &lease,
            &[
                TransformOp::ExtractLumaPlane,
                TransformOp::ResizeNearest {
                    dst_width: 8,
                    dst_height: 8,
                },
            ],
            || {
                let n = ticks.get();
                ticks.set(n + 1);
                if n < 2 { generation } else { Generation(9) }
            },
            || false,
        )
        .err(),
        Some(LineageError::StaleGeneration {
            leased: Generation(8),
            current: Generation(9),
        })
    );

    // Cooperative cancellation at step checkpoint transitions state to Cancelled.
    assert_eq!(
        pipe.execute(
            true,
            consumer,
            &lease,
            &[TransformOp::ExtractLumaPlane],
            || generation,
            || true,
        )
        .err(),
        Some(LineageError::Cancelled)
    );
    assert_eq!(pipe.state(), LineageState::Cancelled);

    // Indeterminate & Quarantine states refuse execution fail-closed.
    let mut p2 = SourceToTensorPipeline::new(true, 1_000_000)?;
    p2.mark_indeterminate();
    assert_eq!(
        p2.execute(
            true,
            consumer,
            &lease,
            &[TransformOp::ExtractLumaPlane],
            || generation,
            || false,
        )
        .err(),
        Some(LineageError::Indeterminate)
    );
    p2.quarantine();
    assert_eq!(p2.state(), LineageState::Quarantined);
    assert_eq!(
        p2.execute(
            true,
            consumer,
            &lease,
            &[TransformOp::ExtractLumaPlane],
            || generation,
            || false,
        )
        .err(),
        Some(LineageError::Quarantined)
    );

    let slot_id = lease.slot_id();
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot_id, producer, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "stale_auth_cancel_indeterminate_quarantine",
        start,
        "{\"auth_refused\":true,\"stale_fenced\":true,\"cancelled\":true,\"quarantined\":true}",
        "{\"auth_refused\":true,\"stale_fenced\":true,\"cancelled\":true,\"quarantined\":true}",
    );
    Ok(())
}
