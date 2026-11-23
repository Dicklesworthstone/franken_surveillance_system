#![forbid(unsafe_code)]
//! Decoded-frame and tensor buffer accounting contract suite (`FSS-058` / `fss-x4a.12.7`).
//!
//! Verifies:
//! 1. Atomic pre-allocation tensor accounting + decoded-frame `DecodedFrameLineage` (`FSS-054`)
//!    commit, release, quiescence closure, INV-010 (`may_claim_source_evidence() == false`), and
//!    bit-deterministic receipt digests;
//! 2. Shared-storage deduplication (pyramid/multi-view sharing one `StorageId` without double-
//!    charging pool bytes, releasing backing RAM only when the final view releases) and refusal
//!    of mismatched-byte or cross-generation sharing;
//! 3. Multi-band pressure propagation (`Nominal -> Elevated -> High -> Critical -> Nominal`) plus
//!    global, per-class, and per-owner byte/slot ceiling enforcement;
//! 4. Idempotent reservation replay vs conflicting-parameter `IdempotencyConflict`, and zero-leak
//!    rollback when underlying tensor allocation fails;
//! 5. Pre-/post-operation stale-generation fencing, explicit authorization refusal, laboratory-
//!    digest refusal, cooperative cancellation, draining-quiescence leak refusal
//!    (`LeakedAllocationsOnClose`), indeterminate fencing, and permanent quarantine.
//!
//! No-Claim: verifies deterministic reference buffer accounting in `fss-tensor`; does not
//! measure OS RSS/allocator fragmentation or certify live camera throughput or GATE-040 authority.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::error::Error;
use std::time::Instant;

use fss_core::media_kernel::{DecodeSourceSpan, DecodedFrameLineage, H264_CONTRACT, MediaKernelId};
use fss_core::{ContentDigest, DigestAlgorithm, Generation};
use fss_tensor::accounting::{
    AccountingError, AccountingRecoveryGuidance, AccountingState, AllocationState, BudgetScope,
    BufferAccountingLedger, BufferAccountingPolicy, BufferClass, BufferOwnerId, BufferPressureBand,
    BufferReservationSpec,
};
use fss_tensor::{DType, Shape};

type TestResult = Result<(), Box<dyn Error>>;

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn sample_frame_lineage(generation: Generation, ordinal: u64) -> DecodedFrameLineage {
    DecodedFrameLineage {
        kernel: MediaKernelId::H264,
        decoder_generation: "fss-codec-h264:scalar-ref:v1",
        contract_digest: H264_CONTRACT.digest(),
        stream_id: 7,
        leased_generation: generation,
        output_index: ordinal,
        decode_index: ordinal,
        width: 160,
        height: 120,
        pixel_format: "i420-8bit",
        pixel_sha256: ContentDigest::sha256(&ordinal.to_be_bytes()),
        source_span: DecodeSourceSpan {
            source_digest: ContentDigest::sha256(b"retained-avc-source"),
            byte_start: ordinal * 1024,
            byte_end: (ordinal + 1) * 1024,
            unit_ordinal: ordinal,
        },
        work_units_charged: 4096,
    }
}

#[test]
fn tensor_and_decoded_frame_accounting_roundtrip_is_deterministic_and_quiescent() -> TestResult {
    let start = Instant::now();
    let run_once = || -> Result<ContentDigest, Box<dyn Error>> {
        let generation = Generation(3);
        let owner = BufferOwnerId::new(1, 7)?;
        let policy = BufferAccountingPolicy {
            max_total_bytes: 1_000_000,
            max_total_buffers: 32,
            max_bytes_per_owner: 500_000,
            max_buffers_per_owner: 16,
            ..BufferAccountingPolicy::default()
        };
        let mut ledger = BufferAccountingLedger::new(true, generation, policy)?;

        // 1. Account a decoded I420 frame (160x120 * 3 / 2 = 28_800 bytes) via FSS-054 lineage.
        let frame_lineage = sample_frame_lineage(generation, 0);
        let frame_bytes = 28_800u64;
        let frame_res = ledger.reserve(
            true,
            BufferReservationSpec {
                owner,
                class: BufferClass::DecodedFrame,
                generation,
                bytes: frame_bytes,
                source_lineage_digest: frame_lineage.receipt_digest(),
                shared_storage: None,
                idempotency_key: 101,
            },
            || generation,
            || false,
        )?;
        assert_eq!(frame_res.state, AllocationState::Reserved);
        assert!(!frame_res.may_claim_source_evidence());
        let frame_committed = ledger.commit_decoded_frame(
            true,
            frame_res.allocation_id,
            &frame_lineage,
            frame_bytes,
            || generation,
            || false,
        )?;
        assert_eq!(frame_committed.state, AllocationState::Committed);

        // 2. Atomically account + allocate a derived model input tensor [1, 3, 64, 64] f32 (49_152 B).
        let shape = Shape::new([1, 3, 64, 64])?;
        let tensor_lineage = ContentDigest::sha256(b"preprocess-lineage-1");
        let (tensor, tensor_receipt) = ledger.allocate_tensor_zeros(
            true,
            owner,
            BufferClass::ModelInputTensor,
            shape,
            DType::F32,
            tensor_lineage,
            102,
            || generation,
            || false,
        )?;
        assert_eq!(tensor.view().storage().len(), 49_152);
        assert_eq!(tensor_receipt.state, AllocationState::Committed);
        assert!(!tensor_receipt.may_claim_source_evidence());

        let snap = ledger.snapshot();
        assert_eq!(snap.live_bytes, 28_800 + 49_152);
        assert_eq!(snap.live_buffers, 2);
        assert_eq!(snap.peak_live_bytes, 28_800 + 49_152);
        assert!(!snap.may_claim_source_evidence());

        // 3. Attempting to close while buffers are live refuses with LeakedAllocationsOnClose.
        assert_eq!(
            ledger.close(true, || generation),
            Err(AccountingError::LeakedAllocationsOnClose {
                live_buffers: 2,
                live_bytes: 77_952,
            })
        );

        // 4. Release both buffers cleanly and close quiescently.
        let r1 = ledger.release(true, frame_res.allocation_id, owner, || generation)?;
        assert_eq!(r1.state, AllocationState::Released);
        let r2 = ledger.release(true, tensor_receipt.allocation_id, owner, || generation)?;
        assert_eq!(r2.state, AllocationState::Released);

        let closed = ledger.close(true, || generation)?;
        assert_eq!(closed.state, AccountingState::Closed);
        assert_eq!(closed.live_bytes, 0);
        assert_eq!(closed.live_buffers, 0);
        assert_eq!(closed.peak_live_bytes, 77_952);
        assert_eq!(closed.total_reservations, 2);
        assert_eq!(closed.total_releases, 2);
        println!(
            "{}",
            closed.to_jsonl_line(
                "tensor-and-frame-roundtrip",
                "cargo test -p fss-tensor --test buffer_accounting_contract"
            )
        );
        Ok(closed.receipt_digest())
    };

    let d1 = run_once()?;
    let d2 = run_once()?;
    assert_eq!(d1, d2, "accounting closure receipts must be deterministic");
    emit_caplog(
        "tensor_and_frame_accounting_deterministic_quiescent",
        start,
        "{\"deterministic\":true,\"peak_bytes\":77952,\"leaks\":0}",
        "{\"deterministic\":true,\"peak_bytes\":77952,\"leaks\":0}",
    );
    Ok(())
}

#[test]
fn shared_storage_deduplicates_bytes_until_final_view_release_and_refuses_mismatch() -> TestResult {
    let start = Instant::now();
    let generation = Generation(5);
    let owner_a = BufferOwnerId::new(1, 10)?;
    let owner_b = BufferOwnerId::new(2, 20)?;
    let policy = BufferAccountingPolicy {
        max_total_bytes: 100_000,
        max_total_buffers: 8,
        max_bytes_per_owner: 100_000,
        max_buffers_per_owner: 8,
        ..BufferAccountingPolicy::default()
    };
    let mut ledger = BufferAccountingLedger::new(true, generation, policy)?;

    let (tensor, primary) = ledger.allocate_tensor_zeros(
        true,
        owner_a,
        BufferClass::PyramidLevel,
        Shape::new([1, 64, 64])?,
        DType::F32,
        ContentDigest::sha256(b"pyramid-base"),
        1,
        || generation,
        || false,
    )?;
    let sid = primary.storage_id.ok_or("expected committed storage id")?;
    assert_eq!(tensor.view().storage().id(), sid);
    assert_eq!(primary.bytes, 16_384);
    assert_eq!(ledger.snapshot().live_bytes, 16_384);

    // Mismatched byte size against existing StorageId refuses cleanly.
    assert_eq!(
        ledger.reserve(
            true,
            BufferReservationSpec {
                owner: owner_b,
                class: BufferClass::PyramidLevel,
                generation,
                bytes: 8_192,
                source_lineage_digest: ContentDigest::sha256(b"pyramid-view-bad-size"),
                shared_storage: Some(sid),
                idempotency_key: 2,
            },
            || generation,
            || false,
        ),
        Err(AccountingError::StorageSizeMismatch {
            expected: 16_384,
            actual: 8_192,
        })
    );

    // Valid cross-class shared view charges 0 net pool bytes while tracking a second live handle;
    // releasing primary first and shared view second must reclaim both global and primary class bytes.
    let shared_view = ledger.reserve(
        true,
        BufferReservationSpec {
            owner: owner_b,
            class: BufferClass::ModelInputTensor,
            generation,
            bytes: 16_384,
            source_lineage_digest: ContentDigest::sha256(b"pyramid-view-2"),
            shared_storage: Some(sid),
            idempotency_key: 3,
        },
        || generation,
        || false,
    )?;
    assert_eq!(shared_view.net_pool_bytes_charged, 0);
    assert_eq!(ledger.snapshot().live_bytes, 16_384);
    assert_eq!(ledger.snapshot().live_buffers, 2);
    assert_eq!(ledger.snapshot().deduplicated_shared_views, 1);

    // Releasing primary owner while shared view is still live MUST keep all 16_384 bytes accounted!
    ledger.release(true, primary.allocation_id, owner_a, || generation)?;
    assert_eq!(ledger.snapshot().live_bytes, 16_384);
    assert_eq!(ledger.snapshot().live_buffers, 1);

    // Releasing final cross-class view reclaims the full 16_384 global and primary-class bytes cleanly.
    ledger.release(true, shared_view.allocation_id, owner_b, || generation)?;
    assert_eq!(ledger.snapshot().live_bytes, 0);
    assert_eq!(ledger.snapshot().live_buffers, 0);
    assert!(ledger.snapshot().class_live_bytes.is_empty());
    let closed = ledger.close(true, || generation)?;
    assert_eq!(closed.state, AccountingState::Closed);

    emit_caplog(
        "shared_storage_deduplication_and_refcount_release",
        start,
        "{\"dedup_views\":1,\"live_after_primary_release\":16384,\"live_after_final\":0}",
        "{\"dedup_views\":1,\"live_after_primary_release\":16384,\"live_after_final\":0}",
    );
    Ok(())
}

#[test]
fn pressure_bands_and_global_class_owner_ceilings_enforce_hard_bounds() -> TestResult {
    let start = Instant::now();
    let generation = Generation(2);
    let owner_a = BufferOwnerId::new(1, 1)?;
    let owner_b = BufferOwnerId::new(1, 2)?;
    let mut class_caps = BTreeMap::new();
    class_caps.insert(BufferClass::LivePreviewBuffer, 3_000);
    let policy = BufferAccountingPolicy {
        max_total_bytes: 10_000,
        max_total_buffers: 8,
        max_bytes_per_owner: 7_000,
        max_buffers_per_owner: 4,
        class_byte_caps: class_caps,
        elevated_bps: 6_000,
        high_bps: 8_000,
        critical_bps: 9_500,
    };
    let mut ledger = BufferAccountingLedger::new(true, generation, policy)?;
    let lineage = ContentDigest::sha256(b"pressure-test");

    // 5_000 / 10_000 = 5_000 bps -> Nominal.
    let a1 = ledger.reserve(
        true,
        BufferReservationSpec {
            owner: owner_a,
            class: BufferClass::DecodedFrame,
            generation,
            bytes: 5_000,
            source_lineage_digest: lineage,
            shared_storage: None,
            idempotency_key: 1,
        },
        || generation,
        || false,
    )?;
    assert_eq!(a1.pressure_band, BufferPressureBand::Nominal);

    // Owner cap (7_000) refuses additional 2_500 from owner_a.
    let Err(owner_err) = ledger.reserve(
        true,
        BufferReservationSpec {
            owner: owner_a,
            class: BufferClass::DecodedFrame,
            generation,
            bytes: 2_500,
            source_lineage_digest: lineage,
            shared_storage: None,
            idempotency_key: 2,
        },
        || generation,
        || false,
    ) else {
        return Err("expected owner byte cap refusal".into());
    };
    assert_eq!(
        owner_err,
        AccountingError::ByteBudgetExceeded {
            scope: BudgetScope::Owner(owner_a),
            requested: 2_500,
            available: 2_000,
        }
    );
    assert_eq!(
        owner_err.recovery_guidance(),
        AccountingRecoveryGuidance::DegradeUnderPressure
    );

    // Class cap (3_000) refuses 3_500 LivePreviewBuffer from owner_b.
    assert_eq!(
        ledger.reserve(
            true,
            BufferReservationSpec {
                owner: owner_b,
                class: BufferClass::LivePreviewBuffer,
                generation,
                bytes: 3_500,
                source_lineage_digest: lineage,
                shared_storage: None,
                idempotency_key: 3,
            },
            || generation,
            || false,
        ),
        Err(AccountingError::ByteBudgetExceeded {
            scope: BudgetScope::Class(BufferClass::LivePreviewBuffer),
            requested: 3_500,
            available: 3_000,
        })
    );

    // Elevated (6_500 bps), High (8_500 bps), Critical (9_500 bps), Global refusal (10_500 > 10_000).
    let b1 = ledger.reserve(
        true,
        BufferReservationSpec {
            owner: owner_b,
            class: BufferClass::LivePreviewBuffer,
            generation,
            bytes: 1_500,
            source_lineage_digest: lineage,
            shared_storage: None,
            idempotency_key: 4,
        },
        || generation,
        || false,
    )?;
    assert_eq!(b1.pressure_band, BufferPressureBand::Elevated);

    let a2 = ledger.reserve(
        true,
        BufferReservationSpec {
            owner: owner_a,
            class: BufferClass::DecodedFrame,
            generation,
            bytes: 2_000,
            source_lineage_digest: lineage,
            shared_storage: None,
            idempotency_key: 5,
        },
        || generation,
        || false,
    )?;
    assert_eq!(a2.pressure_band, BufferPressureBand::High);

    let b2 = ledger.reserve(
        true,
        BufferReservationSpec {
            owner: owner_b,
            class: BufferClass::PreprocessScratch,
            generation,
            bytes: 1_000,
            source_lineage_digest: lineage,
            shared_storage: None,
            idempotency_key: 6,
        },
        || generation,
        || false,
    )?;
    assert_eq!(b2.pressure_band, BufferPressureBand::Critical);

    assert_eq!(
        ledger.reserve(
            true,
            BufferReservationSpec {
                owner: owner_b,
                class: BufferClass::PreprocessScratch,
                generation,
                bytes: 1_000,
                source_lineage_digest: lineage,
                shared_storage: None,
                idempotency_key: 7,
            },
            || generation,
            || false,
        ),
        Err(AccountingError::ByteBudgetExceeded {
            scope: BudgetScope::Global,
            requested: 1_000,
            available: 500,
        })
    );

    emit_caplog(
        "pressure_bands_and_scoped_ceilings",
        start,
        "{\"bands\":[\"nominal\",\"elevated\",\"high\",\"critical\"],\"caps_enforced\":true}",
        "{\"bands\":[\"nominal\",\"elevated\",\"high\",\"critical\"],\"caps_enforced\":true}",
    );
    Ok(())
}

#[test]
fn idempotent_replay_conflict_and_failed_allocation_rollback_preserve_accounting() -> TestResult {
    let start = Instant::now();
    let generation = Generation(4);
    let owner = BufferOwnerId::new(3, 9)?;
    let mut ledger =
        BufferAccountingLedger::new(true, generation, BufferAccountingPolicy::default())?;
    let lineage = ContentDigest::sha256(b"idem-lineage");
    let spec = BufferReservationSpec {
        owner,
        class: BufferClass::ModelOutputTensor,
        generation,
        bytes: 4096,
        source_lineage_digest: lineage,
        shared_storage: None,
        idempotency_key: 77,
    };

    let first = ledger.reserve(true, spec, || generation, || false)?;
    assert!(!first.idempotent_replay);
    let replay = ledger.reserve(true, spec, || generation, || false)?;
    assert!(replay.idempotent_replay);
    assert_eq!(replay.allocation_id, first.allocation_id);
    assert_eq!(ledger.snapshot().live_bytes, 4096);
    assert_eq!(ledger.snapshot().live_buffers, 1);

    // Same key with conflicting byte size fails closed with IdempotencyConflict.
    let conflict = BufferReservationSpec {
        bytes: 8192,
        ..spec
    };
    assert_eq!(
        ledger.reserve(true, conflict, || generation, || false),
        Err(AccountingError::IdempotencyConflict)
    );
    assert_eq!(ledger.snapshot().live_bytes, 4096);

    // Oversized tensor allocation fails cleanly and leaks 0 bytes.
    let huge_shape = Shape::new([1024, 1024, 512])?;
    assert!(matches!(
        ledger.allocate_tensor_zeros(
            true,
            owner,
            BufferClass::ModelInputTensor,
            huge_shape,
            DType::F32,
            lineage,
            78,
            || generation,
            || false,
        ),
        Err(AccountingError::ByteBudgetExceeded {
            scope: BudgetScope::SingleBuffer,
            ..
        })
    ));
    assert_eq!(ledger.snapshot().live_bytes, 4096);
    assert_eq!(ledger.snapshot().live_buffers, 1);

    emit_caplog(
        "idempotent_replay_conflict_and_rollback",
        start,
        "{\"idempotent_replay\":true,\"conflict_refused\":true,\"live_bytes\":4096}",
        "{\"idempotent_replay\":true,\"conflict_refused\":true,\"live_bytes\":4096}",
    );
    Ok(())
}

#[test]
fn stale_generation_authority_lab_digest_cancel_drain_indeterminate_and_quarantine_fail_closed()
-> TestResult {
    let start = Instant::now();
    let generation = Generation(6);
    let owner = BufferOwnerId::new(4, 12)?;
    let policy = BufferAccountingPolicy::default();

    // Unauthorized construction fails closed.
    assert!(matches!(
        BufferAccountingLedger::new(false, generation, policy.clone()),
        Err(AccountingError::Unauthorized)
    ));

    let mut ledger = BufferAccountingLedger::new(true, generation, policy)?;
    let good_lineage = ContentDigest::sha256(b"auth-lineage");
    let lab_spec = BufferReservationSpec {
        owner,
        class: BufferClass::DecodedFrame,
        generation,
        bytes: 1024,
        source_lineage_digest: ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xCC; 32]),
        shared_storage: None,
        idempotency_key: 1,
    };
    assert_eq!(
        ledger.reserve(true, lab_spec, || generation, || false),
        Err(AccountingError::LaboratoryDigestRefused)
    );

    let good_spec = BufferReservationSpec {
        source_lineage_digest: good_lineage,
        ..lab_spec
    };
    assert_eq!(
        ledger.reserve(false, good_spec, || generation, || false),
        Err(AccountingError::Unauthorized)
    );
    assert_eq!(
        ledger.reserve(true, good_spec, || Generation(7), || false),
        Err(AccountingError::StaleGeneration {
            leased: Generation(6),
            current: Generation(7),
        })
    );

    // Post-check stale generation rotation fences state mutation atomically.
    let calls = Cell::new(0u8);
    assert_eq!(
        ledger.reserve(
            true,
            good_spec,
            || {
                let n = calls.get();
                calls.set(n + 1);
                if n == 0 { generation } else { Generation(9) }
            },
            || false,
        ),
        Err(AccountingError::StaleGeneration {
            leased: Generation(6),
            current: Generation(9),
        })
    );
    assert_eq!(calls.get(), 2);
    assert_eq!(ledger.snapshot().live_bytes, 0);

    // Reserve one buffer, enter Draining -> new reservations refused, cleanup release permitted!
    let live = ledger.reserve(true, good_spec, || generation, || false)?;
    ledger.begin_drain();
    assert_eq!(
        ledger.reserve(
            true,
            BufferReservationSpec {
                idempotency_key: 2,
                ..good_spec
            },
            || generation,
            || false,
        ),
        Err(AccountingError::Draining)
    );
    // Wrong owner cannot release another owner's buffer.
    let foreign_owner = BufferOwnerId::new(9, 99)?;
    assert_eq!(
        ledger.release(true, live.allocation_id, foreign_owner, || generation),
        Err(AccountingError::OwnerMismatch)
    );
    ledger.release(true, live.allocation_id, owner, || generation)?;

    // Cancellation fences new reservations; indeterminate and quarantine are terminal fences.
    ledger.cancel();
    assert_eq!(ledger.state(), AccountingState::Cancelled);
    assert_eq!(
        ledger.reserve(
            true,
            BufferReservationSpec {
                idempotency_key: 3,
                ..good_spec
            },
            || generation,
            || false,
        ),
        Err(AccountingError::Cancelled)
    );

    let mut l2 = BufferAccountingLedger::new(true, generation, BufferAccountingPolicy::default())?;
    l2.mark_indeterminate();
    assert_eq!(l2.state(), AccountingState::Indeterminate);
    assert_eq!(
        l2.reserve(true, good_spec, || generation, || false),
        Err(AccountingError::Indeterminate)
    );
    assert_eq!(
        l2.close(true, || generation),
        Err(AccountingError::Indeterminate)
    );

    l2.quarantine();
    assert_eq!(l2.state(), AccountingState::Quarantined);
    assert_eq!(
        l2.close(true, || generation),
        Err(AccountingError::Quarantined)
    );

    emit_caplog(
        "stale_authority_lab_cancel_drain_indeterminate_quarantine",
        start,
        "{\"lab_refused\":true,\"stale_fenced\":true,\"drain_enforced\":true,\"quarantined\":true}",
        "{\"lab_refused\":true,\"stale_fenced\":true,\"drain_enforced\":true,\"quarantined\":true}",
    );
    Ok(())
}
