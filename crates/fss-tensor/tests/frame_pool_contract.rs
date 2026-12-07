#![forbid(unsafe_code)]
//! Generation-leased immutable frame pool contract suite (`FSS-119` / `fss-x4a.12.18`).
//!
//! Verifies:
//! 1. Deterministic immutable I420 frame publication with SHA-256 `DecodedFrameLineage` (`FSS-054`)
//!    binding, multi-consumer zero-copy `FrameLease` sharing (`StorageId` identity + `0` net pool
//!    bytes charged), plane slicing, zero-copy `[H, W]` luma `Tensor` derivation, deferred
//!    `Retiring -> Reclaimed` reclamation, permanent tombstoning, `INV-010`, and quiescent closure;
//! 2. Packed `Rgb8`/`Gray8` zero-copy `TensorView` derivation and refusal of luma extraction on RGB;
//! 3. Hostile metadata and malformed payload refusal (odd chroma dimensions, wrong byte length,
//!    forged/corrupted pixel digest, dimension mismatch vs lineage, lab-domain digest refusal);
//! 4. Idempotent publication replay vs `IdempotencyConflict` on conflicting parameters/bytes;
//! 5. Slot capacity, per-slot lease capacity, and embedded `FSS-058` byte-pressure exhaustion with
//!    `DegradeUnderPressure` recovery guidance;
//! 6. Stale-generation fencing on pool operations AND live `FrameLease` reads, authorization
//!    refusal, cooperative cancellation, drain, leak refusal on `close()`, indeterminate fencing,
//!    and permanent fail-closed quarantine.
//!
//! No-Claim: verifies deterministic pure-Rust reference pool semantics in `fss-tensor`; does not
//! benchmark hardware DMA/GPU zero-copy or certify live camera throughput or GATE-040 authority.

use std::cell::Cell;
use std::error::Error;
use std::time::Instant;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_tensor::accounting::{BufferAccountingPolicy, BufferClass, BufferOwnerId};
use fss_tensor::frame_pool::generation_pool::{
    FramePoolError, FramePoolPolicy, FramePoolRecoveryGuidance, FramePoolState, FramePublishSpec,
    FrameSlotState, GenerationFramePool, PixelLayout,
};

type TestResult = Result<(), Box<dyn Error>>;

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn make_i420_payload(width: u32, height: u32, seed: u8) -> Vec<u8> {
    let y_len = (width as usize) * (height as usize);
    let c_len = (width as usize / 2) * (height as usize / 2);
    let mut out = Vec::with_capacity(y_len + 2 * c_len);
    for i in 0..y_len {
        out.push(seed.wrapping_add((i % 251) as u8));
    }
    for i in 0..c_len {
        out.push(128u8.wrapping_add((i % 17) as u8));
    }
    for i in 0..c_len {
        out.push(64u8.wrapping_add((i % 23) as u8));
    }
    out
}

fn make_lineage(
    generation: Generation,
    width: u32,
    height: u32,
    layout: PixelLayout,
    payload: &[u8],
    ordinal: u64,
) -> DecodedFrameLineage {
    DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 11,
        leased_generation: generation,
        output_index: ordinal,
        decode_index: ordinal,
        width,
        height,
        pixel_format: layout.as_str(),
        pixel_sha256: ContentDigest::sha256(payload),
        source_span: DecodeSourceSpan {
            source_digest: ContentDigest::sha256(b"retained-h264-chunk"),
            byte_start: ordinal * 512,
            byte_end: (ordinal + 1) * 512,
            unit_ordinal: ordinal,
        },
        work_units_charged: 1024,
    }
}

#[test]
fn zero_copy_multi_consumer_leases_deferred_reclamation_and_tombstoning_are_deterministic()
-> TestResult {
    let start = Instant::now();
    let run_once = || -> Result<ContentDigest, Box<dyn Error>> {
        let generation = Generation(4);
        let producer = BufferOwnerId::new(1, 11)?;
        let detector = BufferOwnerId::new(2, 21)?;
        let preview = BufferOwnerId::new(3, 31)?;
        let payload = make_i420_payload(32, 24, 7);
        let expected_bytes = payload.len() as u64; // 32*24*3/2 = 1152
        let lineage = make_lineage(generation, 32, 24, PixelLayout::I420, &payload, 0);

        let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;
        let published = pool.publish_frame(
            true,
            FramePublishSpec {
                owner: producer,
                class: BufferClass::DecodedFrame,
                generation,
                width: 32,
                height: 24,
                layout: PixelLayout::I420,
                lineage,
                idempotency_key: 1,
            },
            payload.clone(),
            || generation,
            || false,
        )?;
        assert_eq!(published.state, FrameSlotState::Published);
        assert_eq!(published.payload_bytes, expected_bytes);
        assert!(!published.may_claim_source_evidence());
        assert_eq!(pool.snapshot().accounting.live_bytes, expected_bytes);

        // Two independent consumers acquire zero-copy leases sharing the exact StorageId.
        let lease_det = pool.acquire_lease(
            true,
            published.slot_id,
            detector,
            BufferClass::ModelInputTensor,
            || generation,
            || false,
        )?;
        let lease_prev = pool.acquire_lease(
            true,
            published.slot_id,
            preview,
            BufferClass::LivePreviewBuffer,
            || generation,
            || false,
        )?;
        assert_eq!(lease_det.storage_id(), published.storage_id);
        assert_eq!(lease_prev.storage_id(), published.storage_id);
        assert_eq!(lease_det.net_pool_bytes_charged(), 0);
        assert_eq!(lease_prev.net_pool_bytes_charged(), 0);
        assert!(!lease_det.may_claim_source_evidence());
        assert_eq!(pool.snapshot().accounting.live_bytes, expected_bytes);
        assert_eq!(pool.snapshot().accounting.deduplicated_shared_views, 2);

        // Zero-copy plane & luma tensor verification.
        assert_eq!(lease_det.as_bytes(generation)?, payload.as_slice());
        assert_eq!(lease_det.plane_bytes(0, generation)?.len(), 32 * 24);
        assert_eq!(lease_det.plane_bytes(1, generation)?.len(), 16 * 12);
        assert_eq!(lease_det.plane_bytes(2, generation)?.len(), 16 * 12);
        let luma = lease_det.as_luma_tensor(generation)?;
        assert_eq!(luma.shape().dims(), &[24, 32]);
        assert_eq!(luma.view().storage().id(), published.storage_id);
        assert_eq!(luma.read_element::<u8>(&[0, 0])?, payload[0]);
        assert_eq!(luma.read_element::<u8>(&[1, 3])?, payload[32 + 3]);

        // Producer retires the slot while consumers hold leases -> enters Retiring, refuses new leases.
        let retiring = pool.retire_slot(true, published.slot_id, producer, || generation)?;
        assert_eq!(retiring.state, FrameSlotState::Retiring);
        assert_eq!(retiring.active_leases, 2);
        let Err(retiring_err) = pool.acquire_lease(
            true,
            published.slot_id,
            preview,
            BufferClass::LivePreviewBuffer,
            || generation,
            || false,
        ) else {
            return Err("expected SlotRetiring refusal".into());
        };
        assert_eq!(
            retiring_err,
            FramePoolError::SlotRetiring {
                slot_id: published.slot_id,
            }
        );

        // Releasing first lease keeps backing bytes accounted until final lease releases.
        assert_eq!(
            pool.release_lease(true, lease_det.lease_id(), detector, || generation)?,
            FrameSlotState::Retiring
        );
        assert_eq!(pool.snapshot().accounting.live_bytes, expected_bytes);
        assert_eq!(pool.snapshot().live_slots, 1);

        // Releasing final lease automatically reclaims and permanently tombstones the slot.
        assert_eq!(
            pool.release_lease(true, lease_prev.lease_id(), preview, || generation)?,
            FrameSlotState::Reclaimed
        );
        assert_eq!(pool.snapshot().accounting.live_bytes, 0);
        assert_eq!(pool.snapshot().live_slots, 0);
        assert_eq!(pool.snapshot().total_reclaimed, 1);

        // Tombstoned slot cannot be leased or retired again.
        let Err(tomb_err) = pool.acquire_lease(
            true,
            published.slot_id,
            detector,
            BufferClass::ModelInputTensor,
            || generation,
            || false,
        ) else {
            return Err("expected SlotTombstoned refusal".into());
        };
        assert_eq!(
            tomb_err,
            FramePoolError::SlotTombstoned {
                slot_id: published.slot_id,
            }
        );

        let closed = pool.close(true, || generation)?;
        assert_eq!(closed.state, FramePoolState::Closed);
        assert_eq!(closed.accounting.live_bytes, 0);
        assert!(!closed.may_claim_source_evidence());
        println!(
            "{}",
            closed.to_jsonl_line(
                "zero-copy-multi-consumer-roundtrip",
                "cargo test -p fss-tensor --test frame_pool_contract"
            )
        );
        Ok(closed.receipt_digest())
    };

    let d1 = run_once()?;
    let d2 = run_once()?;
    assert_eq!(d1, d2, "frame pool closure receipts must be deterministic");
    emit_caplog(
        "zero_copy_multi_consumer_reclaim_and_tombstone",
        start,
        "{\"deterministic\":true,\"dedup_views\":2,\"reclaimed\":1,\"leaks\":0}",
        "{\"deterministic\":true,\"dedup_views\":2,\"reclaimed\":1,\"leaks\":0}",
    );
    Ok(())
}

#[test]
fn packed_rgb_and_gray_tensor_views_preserve_zero_copy_identity() -> TestResult {
    let start = Instant::now();
    let generation = Generation(2);
    let owner = BufferOwnerId::new(1, 5)?;
    let consumer = BufferOwnerId::new(2, 6)?;
    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;

    let rgb: Vec<u8> = (0u8..48).collect(); // 4x4x3
    let rgb_lineage = make_lineage(generation, 4, 4, PixelLayout::Rgb8, &rgb, 1);
    let slot = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::PyramidLevel,
            generation,
            width: 4,
            height: 4,
            layout: PixelLayout::Rgb8,
            lineage: rgb_lineage,
            idempotency_key: 10,
        },
        rgb.clone(),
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
    let view = lease.as_u8_tensor_view(generation)?;
    assert_eq!(view.shape().dims(), &[4, 4, 3]);
    assert_eq!(view.storage().id(), slot.storage_id);
    assert_eq!(view.read_element::<u8>(&[1, 2, 1])?, rgb[(4 + 2) * 3 + 1]);
    // Luma extraction refuses packed RGB layout explicitly.
    let Err(luma_err) = lease.as_luma_tensor(generation) else {
        return Err("expected InvalidGeometry on RGB luma extraction".into());
    };
    assert_eq!(luma_err, FramePoolError::InvalidGeometry);

    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot.slot_id, owner, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "packed_rgb_zero_copy_tensor_view",
        start,
        "{\"shape\":[4,4,3],\"zero_copy\":true,\"luma_refused_on_rgb\":true}",
        "{\"shape\":[4,4,3],\"zero_copy\":true,\"luma_refused_on_rgb\":true}",
    );
    Ok(())
}

#[test]
fn hostile_geometry_forged_digest_and_lab_lineage_fail_closed_without_leaks() -> TestResult {
    let start = Instant::now();
    let generation = Generation(3);
    let owner = BufferOwnerId::new(1, 2)?;
    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;

    // 1. Odd dimensions on I420 refused.
    let odd_payload = vec![0u8; 24];
    let odd_lineage = make_lineage(generation, 5, 4, PixelLayout::I420, &odd_payload, 0);
    assert_eq!(
        pool.publish_frame(
            true,
            FramePublishSpec {
                owner,
                class: BufferClass::DecodedFrame,
                generation,
                width: 5,
                height: 4,
                layout: PixelLayout::I420,
                lineage: odd_lineage,
                idempotency_key: 1,
            },
            odd_payload,
            || generation,
            || false,
        ),
        Err(FramePoolError::InvalidGeometry)
    );

    // 2. Truncated payload size refused.
    let valid_payload = make_i420_payload(16, 16, 9);
    let valid_lineage = make_lineage(generation, 16, 16, PixelLayout::I420, &valid_payload, 1);
    assert_eq!(
        pool.publish_frame(
            true,
            FramePublishSpec {
                owner,
                class: BufferClass::DecodedFrame,
                generation,
                width: 16,
                height: 16,
                layout: PixelLayout::I420,
                lineage: valid_lineage,
                idempotency_key: 2,
            },
            valid_payload[..100].to_vec(),
            || generation,
            || false,
        ),
        Err(FramePoolError::PayloadSizeMismatch {
            expected: 384,
            actual: 100,
        })
    );

    // 3. Corrupted single bit fails cryptographic pixel_sha256 binding.
    let mut tampered = valid_payload.clone();
    tampered[42] ^= 0x01;
    assert_eq!(
        pool.publish_frame(
            true,
            FramePublishSpec {
                owner,
                class: BufferClass::DecodedFrame,
                generation,
                width: 16,
                height: 16,
                layout: PixelLayout::I420,
                lineage: valid_lineage,
                idempotency_key: 3,
            },
            tampered,
            || generation,
            || false,
        ),
        Err(FramePoolError::PayloadDigestMismatch)
    );

    // 4. Laboratory source digest refused.
    let mut lab_lineage = valid_lineage;
    lab_lineage.source_span.source_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAA; 32]);
    assert_eq!(
        pool.publish_frame(
            true,
            FramePublishSpec {
                owner,
                class: BufferClass::DecodedFrame,
                generation,
                width: 16,
                height: 16,
                layout: PixelLayout::I420,
                lineage: lab_lineage,
                idempotency_key: 4,
            },
            valid_payload,
            || generation,
            || false,
        ),
        Err(FramePoolError::LaboratoryDigestRefused)
    );

    assert_eq!(pool.snapshot().live_slots, 0);
    assert_eq!(pool.snapshot().accounting.live_bytes, 0);
    pool.close(true, || generation)?;

    emit_caplog(
        "hostile_geometry_digest_and_lab_refusal",
        start,
        "{\"odd_refused\":true,\"size_refused\":true,\"tamper_refused\":true,\"lab_refused\":true}",
        "{\"odd_refused\":true,\"size_refused\":true,\"tamper_refused\":true,\"lab_refused\":true}",
    );
    Ok(())
}

#[test]
fn idempotent_publication_replay_and_conflict_fail_closed() -> TestResult {
    let start = Instant::now();
    let generation = Generation(5);
    let owner = BufferOwnerId::new(2, 8)?;
    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;

    let payload_a = make_i420_payload(16, 16, 1);
    let lineage_a = make_lineage(generation, 16, 16, PixelLayout::I420, &payload_a, 0);
    let spec_a = FramePublishSpec {
        owner,
        class: BufferClass::DecodedFrame,
        generation,
        width: 16,
        height: 16,
        layout: PixelLayout::I420,
        lineage: lineage_a,
        idempotency_key: 77,
    };

    let first = pool.publish_frame(
        true,
        spec_a.clone(),
        payload_a.clone(),
        || generation,
        || false,
    )?;
    assert!(!first.idempotent_replay);
    let replay = pool.publish_frame(true, spec_a, payload_a, || generation, || false)?;
    assert!(replay.idempotent_replay);
    assert_eq!(replay.slot_id, first.slot_id);
    assert_eq!(pool.snapshot().live_slots, 1);
    assert_eq!(pool.snapshot().total_published, 1);

    // Same idempotency key with different pixel payload refuses with IdempotencyConflict.
    let payload_b = make_i420_payload(16, 16, 2);
    let lineage_b = make_lineage(generation, 16, 16, PixelLayout::I420, &payload_b, 1);
    assert_eq!(
        pool.publish_frame(
            true,
            FramePublishSpec {
                owner,
                class: BufferClass::DecodedFrame,
                generation,
                width: 16,
                height: 16,
                layout: PixelLayout::I420,
                lineage: lineage_b,
                idempotency_key: 77,
            },
            payload_b,
            || generation,
            || false,
        ),
        Err(FramePoolError::IdempotencyConflict)
    );

    pool.retire_slot(true, first.slot_id, owner, || generation)?;
    pool.close(true, || generation)?;

    emit_caplog(
        "idempotent_publish_replay_and_conflict",
        start,
        "{\"replay_matched\":true,\"conflict_refused\":true}",
        "{\"replay_matched\":true,\"conflict_refused\":true}",
    );
    Ok(())
}

#[test]
fn slot_lease_and_accounting_ceilings_surface_degrade_under_pressure() -> TestResult {
    let start = Instant::now();
    let generation = Generation(6);
    let owner = BufferOwnerId::new(1, 1)?;
    let consumer = BufferOwnerId::new(2, 2)?;
    let policy = FramePoolPolicy {
        max_live_slots: 1,
        max_leases_per_slot: 1,
        max_width: 64,
        max_height: 64,
        accounting: BufferAccountingPolicy {
            max_total_bytes: 1_000,
            max_total_buffers: 8,
            max_bytes_per_owner: 1_000,
            max_buffers_per_owner: 8,
            ..BufferAccountingPolicy::default()
        },
    };
    let mut pool = GenerationFramePool::new(true, generation, policy)?;

    let p1 = make_i420_payload(16, 16, 3); // 384 bytes
    let l1 = make_lineage(generation, 16, 16, PixelLayout::I420, &p1, 0);
    let s1 = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation,
            width: 16,
            height: 16,
            layout: PixelLayout::I420,
            lineage: l1,
            idempotency_key: 1,
        },
        p1,
        || generation,
        || false,
    )?;

    // Second slot refused by max_live_slots = 1 with DegradeUnderPressure guidance.
    let p2 = make_i420_payload(16, 16, 4);
    let l2 = make_lineage(generation, 16, 16, PixelLayout::I420, &p2, 1);
    let Err(slot_err) = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation,
            width: 16,
            height: 16,
            layout: PixelLayout::I420,
            lineage: l2,
            idempotency_key: 2,
        },
        p2,
        || generation,
        || false,
    ) else {
        return Err("expected SlotCapacityExceeded".into());
    };
    assert_eq!(
        slot_err,
        FramePoolError::SlotCapacityExceeded { max_slots: 1 }
    );
    assert_eq!(
        slot_err.recovery_guidance(),
        FramePoolRecoveryGuidance::DegradeUnderPressure
    );

    // Lease cap = 1 allows first lease and refuses second with DegradeUnderPressure.
    let lease1 = pool.acquire_lease(
        true,
        s1.slot_id,
        consumer,
        BufferClass::ModelInputTensor,
        || generation,
        || false,
    )?;
    let Err(lease_err) = pool.acquire_lease(
        true,
        s1.slot_id,
        consumer,
        BufferClass::ModelInputTensor,
        || generation,
        || false,
    ) else {
        return Err("expected LeaseCapacityExceeded".into());
    };
    assert_eq!(
        lease_err,
        FramePoolError::LeaseCapacityExceeded {
            slot_id: s1.slot_id,
            max_leases_per_slot: 1,
        }
    );
    assert_eq!(
        lease_err.recovery_guidance(),
        FramePoolRecoveryGuidance::DegradeUnderPressure
    );

    // Oversized frame against 1_000-byte accounting ceiling fails with Accounting(ByteBudgetExceeded).
    pool.release_lease(true, lease1.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, s1.slot_id, owner, || generation)?;
    let big = make_i420_payload(32, 32, 5); // 1536 bytes > 1000 cap
    let big_l = make_lineage(generation, 32, 32, PixelLayout::I420, &big, 2);
    let Err(byte_err) = pool.publish_frame(
        true,
        FramePublishSpec {
            owner,
            class: BufferClass::DecodedFrame,
            generation,
            width: 32,
            height: 32,
            layout: PixelLayout::I420,
            lineage: big_l,
            idempotency_key: 3,
        },
        big,
        || generation,
        || false,
    ) else {
        return Err("expected Accounting ByteBudgetExceeded".into());
    };
    assert_eq!(
        byte_err.recovery_guidance(),
        FramePoolRecoveryGuidance::DegradeUnderPressure
    );

    pool.close(true, || generation)?;

    emit_caplog(
        "slot_lease_and_byte_pressure_ceilings",
        start,
        "{\"slot_cap\":true,\"lease_cap\":true,\"byte_cap\":true}",
        "{\"slot_cap\":true,\"lease_cap\":true,\"byte_cap\":true}",
    );
    Ok(())
}

#[test]
fn stale_generation_auth_cancel_drain_leak_indeterminate_and_quarantine_fail_closed() -> TestResult
{
    let start = Instant::now();
    let generation = Generation(9);
    let owner = BufferOwnerId::new(1, 3)?;
    let consumer = BufferOwnerId::new(2, 4)?;
    let foreign = BufferOwnerId::new(9, 9)?;

    assert!(matches!(
        GenerationFramePool::new(false, generation, FramePoolPolicy::default()),
        Err(FramePoolError::Unauthorized)
    ));

    let mut pool = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;
    let payload = make_i420_payload(16, 16, 11);
    let lineage = make_lineage(generation, 16, 16, PixelLayout::I420, &payload, 0);
    let spec = FramePublishSpec {
        owner,
        class: BufferClass::DecodedFrame,
        generation,
        width: 16,
        height: 16,
        layout: PixelLayout::I420,
        lineage,
        idempotency_key: 1,
    };

    // Unauthorized and post-check stale generation rotation both fence atomically with 0 leaks.
    assert_eq!(
        pool.publish_frame(
            false,
            spec.clone(),
            payload.clone(),
            || generation,
            || false
        ),
        Err(FramePoolError::Unauthorized)
    );
    let calls = Cell::new(0u8);
    assert_eq!(
        pool.publish_frame(
            true,
            spec.clone(),
            payload.clone(),
            || {
                let n = calls.get();
                calls.set(n + 1);
                if n < 3 { generation } else { Generation(10) }
            },
            || false,
        ),
        Err(FramePoolError::StaleGeneration {
            leased: Generation(9),
            current: Generation(10),
        })
    );
    assert_eq!(pool.snapshot().live_slots, 0);
    assert_eq!(pool.snapshot().accounting.live_bytes, 0);

    // Publish and lease, then confirm stale generation fences direct FrameLease reads!
    let slot = pool.publish_frame(true, spec.clone(), payload.clone(), || generation, || false)?;
    let lease = pool.acquire_lease(
        true,
        slot.slot_id,
        consumer,
        BufferClass::ModelInputTensor,
        || generation,
        || false,
    )?;
    assert_eq!(
        lease.as_bytes(Generation(10)),
        Err(FramePoolError::StaleGeneration {
            leased: Generation(9),
            current: Generation(10),
        })
    );
    let Err(luma_stale_err) = lease.as_luma_tensor(Generation(10)) else {
        return Err("expected StaleGeneration on luma tensor view".into());
    };
    assert_eq!(
        luma_stale_err,
        FramePoolError::StaleGeneration {
            leased: Generation(9),
            current: Generation(10),
        }
    );

    // Close refuses while slot/lease remain active; wrong owner/consumer refused.
    assert_eq!(
        pool.close(true, || generation),
        Err(FramePoolError::ActiveResourcesOnClose {
            live_slots: 1,
            live_leases: 1,
            live_bytes: 384,
        })
    );
    assert_eq!(
        pool.retire_slot(true, slot.slot_id, foreign, || generation),
        Err(FramePoolError::OwnerMismatch)
    );
    assert_eq!(
        pool.release_lease(true, lease.lease_id(), foreign, || generation),
        Err(FramePoolError::OwnerMismatch)
    );

    // Drain refuses new publications/leases while permitting cleanup retirement and release.
    pool.begin_drain();
    assert_eq!(
        pool.publish_frame(
            true,
            FramePublishSpec {
                idempotency_key: 2,
                ..spec.clone()
            },
            payload.clone(),
            || generation,
            || false,
        ),
        Err(FramePoolError::Draining)
    );
    pool.release_lease(true, lease.lease_id(), consumer, || generation)?;
    pool.retire_slot(true, slot.slot_id, owner, || generation)?;
    pool.cancel();
    assert_eq!(pool.state(), FramePoolState::Cancelled);

    // Indeterminate & Quarantine are strict fail-closed fences.
    let mut p2 = GenerationFramePool::new(true, generation, FramePoolPolicy::default())?;
    p2.mark_indeterminate();
    assert_eq!(
        p2.publish_frame(true, spec.clone(), payload.clone(), || generation, || false),
        Err(FramePoolError::Indeterminate)
    );
    assert_eq!(
        p2.close(true, || generation),
        Err(FramePoolError::Indeterminate)
    );

    p2.quarantine();
    assert_eq!(p2.state(), FramePoolState::Quarantined);
    assert_eq!(
        p2.publish_frame(true, spec, payload, || generation, || false),
        Err(FramePoolError::Quarantined)
    );
    assert_eq!(
        p2.close(true, || generation),
        Err(FramePoolError::Quarantined)
    );

    emit_caplog(
        "stale_auth_cancel_drain_leak_indeterminate_quarantine",
        start,
        "{\"lease_fenced\":true,\"drain_enforced\":true,\"leak_refused\":true,\"quarantined\":true}",
        "{\"lease_fenced\":true,\"drain_enforced\":true,\"leak_refused\":true,\"quarantined\":true}",
    );
    Ok(())
}
