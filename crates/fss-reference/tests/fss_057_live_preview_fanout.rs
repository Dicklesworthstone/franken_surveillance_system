#![forbid(unsafe_code)]
//! End-to-end contract, differential, pressure-shedding, slow-consumer isolation, crash/restart,
//! and adversarial fault suite for `FSS-057` (`fss-x4a.12.6` — Live preview bounded fan-out).

use std::time::Instant;

use fss_core::media_kernel::{H264_CONTRACT, H265_CONTRACT, MJPEG_CONTRACT};
use fss_core::media_pressure::{
    MediaDegradationRung, MediaPressureLadderPolicy, MediaSchedulingLane,
};
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};
use fss_reference::live_preview_fanout::{
    FanoutAuthority, FanoutError, FanoutOutcomeKind, FanoutPoll, FanoutPublishOutcome,
    FanoutRecoveryGuidance, FanoutStageOutcome, FanoutState, LIVE_PREVIEW_DELIVERY_RECEIPT_DOMAIN,
    LIVE_PREVIEW_POLICY_DOMAIN, LivePreviewFanoutHub, LivePreviewFanoutPolicy, LivePreviewProfile,
    PreviewFragmentInput, ReferenceCursorOracle, reference_cursor_state,
};

const REPRO_CMD: &str = "scripts/e2e/run.sh scripts/e2e/fss_057_live_preview_fanout.sh";

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str, digest: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn make_authority(cap: &str, gen_val: u64, granted: bool) -> FanoutAuthority {
    FanoutAuthority {
        principal: "operator.live.wall".to_owned(),
        capability: cap.to_owned(),
        contract_basis_digest: ContentDigest::sha256(b"fss-057-contract-basis-v1"),
        privacy_binding_digest: ContentDigest::sha256(b"fss-057-privacy-disclosure-v1"),
        current_generation: Generation(gen_val),
        granted,
    }
}

fn make_fragment(
    profile: LivePreviewProfile,
    ordinal: u64,
    payload: Vec<u8>,
    captured_ns: i128,
    starts_with_keyframe: bool,
    audio_present: bool,
) -> PreviewFragmentInput {
    let payload_sha256 = ContentDigest::sha256(&payload);
    PreviewFragmentInput {
        source_root: ContentDigest::sha256(
            &format!("source-root-{}-{ordinal}", profile.as_str()).into_bytes(),
        ),
        lineage_receipt_digest: ContentDigest::sha256(
            &format!("lineage-{}-{ordinal}", profile.as_str()).into_bytes(),
        ),
        profile,
        starts_with_keyframe,
        audio_present,
        sample_count: 30,
        decode_interval_ticks: (ordinal * 90_000)..((ordinal + 1) * 90_000),
        time_scale: 90_000,
        source_captured_ns: TimestampNs(captured_ns),
        payload,
        payload_sha256,
    }
}

#[test]
fn fss_057_multi_client_bounded_fanout_and_slow_consumer_isolation() {
    let start = Instant::now();
    assert_eq!(
        LIVE_PREVIEW_POLICY_DOMAIN,
        "fss.live_preview_fanout_policy.v1"
    );

    let mut last_audit_digest = ContentDigest::sha256(b"");
    for (profile, contract) in [
        (LivePreviewProfile::AvcRemux, &H264_CONTRACT),
        (LivePreviewProfile::HevcRemux, &H265_CONTRACT),
        (LivePreviewProfile::MjpegProxy, &MJPEG_CONTRACT),
    ] {
        let p_pol = MediaPressureLadderPolicy::reference_for_contract("pressure-gen-1", contract)
            .expect("pressure policy");
        let mut f_pol = LivePreviewFanoutPolicy::reference_for(
            "fanout-gen-1",
            profile,
            contract,
            &p_pol,
            ContentDigest::sha256(b"fss-057-privacy-disclosure-v1"),
            TimestampNs(200_000_000_000),
        )
        .expect("fanout policy");
        f_pol.max_ring_fragments = 2; // Tight 2-fragment ring to trigger real eviction & slow-viewer isolation!
        f_pol.max_ring_bytes = 256;
        f_pol.max_fragment_bytes = 128;

        let pub_auth = make_authority(FanoutAuthority::CAP_PUBLISH, 12, true);
        let view_auth = make_authority(FanoutAuthority::CAP_VIEW, 12, true);
        let mut hub = LivePreviewFanoutHub::new(
            f_pol,
            contract,
            p_pol,
            57,
            TimestampNs(1_000_000_000),
            &pub_auth,
        )
        .expect("hub");

        // Subscribe 3 concurrent viewers: fast_v1, slow_v2 (unread gap), partial_v3 (mid-transfer eviction).
        let fast_v1 = hub
            .subscribe(
                MediaSchedulingLane::Interactive,
                TimestampNs(100_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .expect("fast_v1");
        let slow_v2 = hub
            .subscribe(
                MediaSchedulingLane::Interactive,
                TimestampNs(100_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .expect("slow_v2");
        let partial_v3 = hub
            .subscribe(
                MediaSchedulingLane::Incident,
                TimestampNs(100_000_000_000),
                TimestampNs(1_000_000_000),
                &view_auth,
            )
            .expect("partial_v3");
        assert_eq!(hub.active_subscribers(), 3);

        // Publish 4 fragments sequentially into a 2-fragment ring.
        // fast_v1 consumes every fragment completely in chunks; partial_v3 reads 4 bytes of seq 1 and stalls;
        // slow_v2 never reads until after seq 4 is published!
        for seq in 1..=4u64 {
            let t_cap = i128::from(seq) * 1_000_000_000;
            let payload = format!("frag-{}-{seq:02}-payload-bytes", profile.as_str()).into_bytes();
            let input = make_fragment(profile, seq, payload.clone(), t_cap, true, false);
            let root = input.source_root;

            // Root-last visibility: staged is NOT visible until publish_durable!
            let stage = hub
                .stage_fragment(
                    input.clone(),
                    TimestampNs(t_cap + 20_000_000),
                    &pub_auth,
                    || false,
                )
                .expect("stage");
            assert!(matches!(stage, FanoutStageOutcome::Staged { .. }));
            // Idempotent re-stage preserves single candidate.
            assert_eq!(
                hub.stage_fragment(input, TimestampNs(t_cap + 25_000_000), &pub_auth, || false)
                    .expect("re-stage"),
                FanoutStageOutcome::AlreadyStaged { source_root: root }
            );
            assert!(matches!(
                hub.poll_next(&fast_v1, TimestampNs(t_cap + 30_000_000), &view_auth)
                    .expect("poll before durable ack"),
                FanoutPoll::WaitingForNext { .. }
            ));

            // Publish durable ack -> now visible!
            let pub_out = hub
                .publish_durable(root, TimestampNs(t_cap + 40_000_000), &pub_auth, || false)
                .expect("publish");
            assert!(matches!(pub_out, FanoutPublishOutcome::PublishedVisible(_)));
            // Idempotent duplicate durable ack.
            assert_eq!(
                hub.publish_durable(root, TimestampNs(t_cap + 45_000_000), &pub_auth, || false)
                    .expect("dup publish"),
                FanoutPublishOutcome::AlreadyPublished { sequence: seq }
            );

            // Differential oracle check on ring bounds!
            let expected_oldest = seq.saturating_sub(1).max(1);
            assert_eq!(hub.ring_sequence_range(), Some((expected_oldest, seq)));
            assert_eq!(
                reference_cursor_state(seq, hub.ring_sequence_range()),
                ReferenceCursorOracle::Resident(seq)
            );

            // fast_v1 polls & streams full payload in two bounded zero-copy borrowed slices!
            let poll = hub
                .poll_next(&fast_v1, TimestampNs(t_cap + 50_000_000), &view_auth)
                .expect("fast poll");
            match poll {
                FanoutPoll::FragmentReady { meta, receipt } => {
                    assert_eq!(meta.sequence, seq);
                    assert_eq!(receipt.end_to_end_latency_ns, 50_000_000);
                    assert!(receipt.audio_off_verified);
                    assert_eq!(receipt.provenance_class, ProvenanceClass::Derived);
                    assert!(!receipt.may_claim_source_evidence());
                    assert!(!receipt.grants_effect_authority());
                    let line = receipt.to_jsonl_line("multi_client_fanout", REPRO_CMD);
                    assert!(line.contains(LIVE_PREVIEW_DELIVERY_RECEIPT_DOMAIN));
                    assert!(!line.contains("secret"));
                    assert!(!line.contains("password"));
                }
                other => panic!("expected FragmentReady for fast_v1, got {other:?}"),
            }

            let mut received = Vec::new();
            let mut offset = 0usize;
            while offset < payload.len() {
                let slice = hub
                    .offer_slice(
                        &fast_v1,
                        seq,
                        offset,
                        8,
                        TimestampNs(t_cap + 55_000_000),
                        &view_auth,
                    )
                    .expect("offer");
                let take = slice.len().min(6); // partial write tests unused-tail refund!
                received.extend_from_slice(&slice[..take]);
                hub.ack_write(
                    &fast_v1,
                    seq,
                    take,
                    TimestampNs(t_cap + 60_000_000),
                    &view_auth,
                )
                .expect("ack");
                offset += take;
            }
            assert_eq!(received, payload);

            // On seq 1, partial_v3 starts reading 4 bytes and stalls so eviction of seq 1 (when seq 3 arrives)
            // catches it mid-fragment!
            if seq == 1 {
                let s = hub
                    .offer_slice(
                        &partial_v3,
                        1,
                        0,
                        4,
                        TimestampNs(t_cap + 65_000_000),
                        &view_auth,
                    )
                    .expect("partial offer");
                assert_eq!(s.len(), 4);
                hub.ack_write(
                    &partial_v3,
                    1,
                    4,
                    TimestampNs(t_cap + 70_000_000),
                    &view_auth,
                )
                .expect("partial ack");
            }
        }

        // Now ring contains [3, 4]; seq 1 and seq 2 were evicted!
        // Differential oracle predicts slow_v2 (at seq 1) missed exactly 2 fragments -> resume at 3!
        assert_eq!(
            reference_cursor_state(1, hub.ring_sequence_range()),
            ReferenceCursorOracle::EvictedGap {
                skipped: 2,
                resume_at: 3
            }
        );
        match hub
            .poll_next(&slow_v2, TimestampNs(4_200_000_000), &view_auth)
            .expect("slow_v2 explicit gap")
        {
            FanoutPoll::DiscontinuityGap {
                skipped_fragments,
                next_sequence,
                receipt,
                ..
            } => {
                assert_eq!(skipped_fragments, 2);
                assert_eq!(next_sequence, 3);
                assert_eq!(receipt.completeness, Completeness::Partial);
                assert_eq!(receipt.skipped_fragments, 2);
            }
            other => panic!("expected DiscontinuityGap for slow_v2, got {other:?}"),
        }
        // After acknowledging gap, slow_v2 cleanly receives seq 3!
        assert!(matches!(
            hub.poll_next(&slow_v2, TimestampNs(4_210_000_000), &view_auth)
                .expect("slow_v2 resume seq 3"),
            FanoutPoll::FragmentReady { meta, .. } if meta.sequence == 3
        ));

        // partial_v3 was mid-fragment when seq 1 was evicted -> MUST fail closed (never splice corrupt bytes)!
        let evicted_err = hub
            .poll_next(&partial_v3, TimestampNs(4_220_000_000), &view_auth)
            .unwrap_err();
        assert_eq!(evicted_err, FanoutError::PartialFragmentEvicted);
        assert_eq!(
            evicted_err.recovery_guidance(),
            FanoutRecoveryGuidance::ResubscribeAtKeyframe
        );

        let audit = hub
            .drain(TimestampNs(4_300_000_000), &pub_auth)
            .expect("drain");
        assert_eq!(audit.terminal_state, FanoutState::Drained);
        assert_eq!(audit.fragments_published, 4);
        assert_eq!(audit.fragments_evicted, 2);
        assert_eq!(audit.remaining_subscribers, 0);
        assert_eq!(audit.remaining_resident_bytes, 0);
        assert!(audit.audio_off_verified);
        assert!(!audit.may_claim_source_evidence());
        assert!(!audit.grants_effect_authority());
        last_audit_digest = audit.audit_digest();
    }

    emit_caplog(
        "fss_057_multi_client_bounded_fanout_and_slow_consumer_isolation",
        start,
        "{\"profiles\":3,\"published_per_profile\":4,\"evictions_per_profile\":2,\"audio_off_verified\":true}",
        "{\"profiles\":3,\"published_per_profile\":4,\"evictions_per_profile\":2,\"audio_off_verified\":true}",
        &last_audit_digest.to_text(),
    );
}

#[test]
fn fss_057_pressure_ladder_shedding_and_incident_priority() {
    let start = Instant::now();
    let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-gen-57", &H264_CONTRACT)
        .expect("pressure policy");
    let f_pol = LivePreviewFanoutPolicy::reference_for(
        "fanout-pressure-1",
        LivePreviewProfile::AvcRemux,
        &H264_CONTRACT,
        &p_pol,
        ContentDigest::sha256(b"fss-057-privacy-disclosure-v1"),
        TimestampNs(200_000_000_000),
    )
    .expect("fanout policy");
    let pub_auth = make_authority(FanoutAuthority::CAP_PUBLISH, 19, true);
    let view_auth = make_authority(FanoutAuthority::CAP_VIEW, 19, true);

    let mut hub = LivePreviewFanoutHub::new(
        f_pol,
        &H264_CONTRACT,
        p_pol,
        58,
        TimestampNs(1_000_000_000),
        &pub_auth,
    )
    .expect("hub");

    // Engage Rung 1 (2_000 bps = 20% UI refresh thinning): deterministic shedding without touching source custody!
    hub.apply_pressure_rung(
        MediaDegradationRung::Rung1ReduceUiThumbnails,
        TimestampNs(1_100_000_000),
        &pub_auth,
    )
    .expect("rung 1");

    let mut staged_count = 0u64;
    let mut shed_count = 0u64;
    for seq in 1..=10u64 {
        let t = i128::from(seq) * 1_000_000_000 + 200_000_000;
        let f = make_fragment(
            LivePreviewProfile::AvcRemux,
            seq,
            format!("pressure-frag-{seq}").into_bytes(),
            t - 10_000_000,
            true,
            false,
        );
        let root = f.source_root;
        match hub
            .stage_fragment(f, TimestampNs(t), &pub_auth, || false)
            .expect("stage")
        {
            FanoutStageOutcome::Staged { .. } => {
                staged_count += 1;
                hub.publish_durable(root, TimestampNs(t + 10_000_000), &pub_auth, || false)
                    .expect("publish");
            }
            FanoutStageOutcome::ShedUnderPressure { governing_rung, .. } => {
                assert_eq!(
                    governing_rung,
                    MediaDegradationRung::Rung1ReduceUiThumbnails
                );
                shed_count += 1;
                // Matching durable source ack for a pressure-shed fragment returns SkippedNotStaged cleanly!
                assert_eq!(
                    hub.publish_durable(root, TimestampNs(t + 10_000_000), &pub_auth, || false)
                        .expect("publish shed"),
                    FanoutPublishOutcome::SkippedNotStaged { source_root: root }
                );
            }
            other => panic!("unexpected stage outcome: {other:?}"),
        }
    }
    assert!(staged_count >= 2 && shed_count >= 6);

    // Engage Rung 6 (Observability Degraded): new optional Interactive viewer is REFUSED fail-closed,
    // while active Incident lane viewer remains admissible and sees observability_degraded=true!
    hub.apply_pressure_rung(
        MediaDegradationRung::Rung6MarkObservabilityDegraded,
        TimestampNs(12_000_000_000),
        &pub_auth,
    )
    .expect("rung 6");

    let opt_err = hub
        .subscribe(
            MediaSchedulingLane::Interactive,
            TimestampNs(100_000_000_000),
            TimestampNs(12_100_000_000),
            &view_auth,
        )
        .unwrap_err();
    assert_eq!(
        opt_err,
        FanoutError::RejectedUnderPressure {
            rung: MediaDegradationRung::Rung6MarkObservabilityDegraded
        }
    );
    assert_eq!(opt_err.outcome_kind(), FanoutOutcomeKind::PressureDegraded);
    assert_eq!(
        opt_err.recovery_guidance(),
        FanoutRecoveryGuidance::WaitForPressureRecovery
    );

    let inc_lease = hub
        .subscribe(
            MediaSchedulingLane::Incident,
            TimestampNs(100_000_000_000),
            TimestampNs(12_200_000_000),
            &view_auth,
        )
        .expect("incident viewer admitted even at rung 6");
    match hub
        .poll_next(&inc_lease, TimestampNs(12_300_000_000), &view_auth)
        .expect("incident poll")
    {
        FanoutPoll::FragmentReady { receipt, .. } | FanoutPoll::WaitingForNext { receipt } => {
            assert!(receipt.observability_degraded);
            assert_eq!(receipt.resource_pressure, ResourcePressure::Critical);
            assert_eq!(receipt.knowledge_state, KnowledgeState::NotObservable);
            assert_eq!(receipt.completeness, Completeness::Partial);
        }
        other => panic!("unexpected poll at rung 6: {other:?}"),
    }

    let audit = hub
        .drain(TimestampNs(12_500_000_000), &pub_auth)
        .expect("drain");
    assert_eq!(audit.fragments_shed_under_pressure, shed_count);
    assert_eq!(audit.pressure_rejected_subscriptions, 1);

    emit_caplog(
        "fss_057_pressure_ladder_shedding_and_incident_priority",
        start,
        "{\"rung1_thinning\":true,\"rung6_optional_rejected\":true,\"rung6_incident_preserved\":true,\"pressure_rejected_subs\":1}",
        &format!(
            "{{\"rung1_thinning\":{},\"rung6_optional_rejected\":true,\"rung6_incident_preserved\":true,\"pressure_rejected_subs\":{}}}",
            staged_count >= 2 && shed_count >= 6,
            audit.pressure_rejected_subscriptions,
        ),
        &audit.audit_digest().to_text(),
    );
}

#[test]
fn fss_057_faults_audio_off_stale_surface_tamper_indeterminate_cancel_crash_restart() {
    let start = Instant::now();
    let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-gen-fault", &H264_CONTRACT)
        .expect("pressure policy");
    let mut f_pol = LivePreviewFanoutPolicy::reference_for(
        "fanout-fault-1",
        LivePreviewProfile::AvcRemux,
        &H264_CONTRACT,
        &p_pol,
        ContentDigest::sha256(b"fss-057-privacy-disclosure-v1"),
        TimestampNs(200_000_000_000),
    )
    .expect("fanout policy");
    f_pol.max_subscribers = 2;
    f_pol.max_per_subscriber_bytes = 20;

    let pub_auth = make_authority(FanoutAuthority::CAP_PUBLISH, 29, true);
    let view_auth = make_authority(FanoutAuthority::CAP_VIEW, 29, true);
    let admin_auth = make_authority(FanoutAuthority::CAP_ADMIN, 29, true);

    // 1. Policy refuses "latest" generation and laboratory digests (INV-032).
    let mut bad_latest = f_pol.clone();
    bad_latest.policy_generation_id = "latest".to_owned();
    assert_eq!(
        bad_latest.validate(&H264_CONTRACT, &p_pol),
        Err(FanoutError::InvalidPolicy {
            field: "policy_generation_id"
        })
    );
    let mut lab_pol = f_pol.clone();
    lab_pol.privacy_binding_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x99; 32]);
    assert_eq!(
        lab_pol.validate(&H264_CONTRACT, &p_pol),
        Err(FanoutError::LaboratoryDigestRefused)
    );

    // 2. Revoked authority fails closed.
    let revoked = make_authority(FanoutAuthority::CAP_PUBLISH, 29, false);
    assert_eq!(
        LivePreviewFanoutHub::new(
            f_pol.clone(),
            &H264_CONTRACT,
            p_pol.clone(),
            59,
            TimestampNs(1_000_000_000),
            &revoked,
        )
        .unwrap_err(),
        FanoutError::Unauthorized
    );

    let mut hub = LivePreviewFanoutHub::new(
        f_pol.clone(),
        &H264_CONTRACT,
        p_pol.clone(),
        59,
        TimestampNs(1_000_000_000),
        &pub_auth,
    )
    .expect("hub");

    // 3. INV-008 audio hard-off, non-keyframe refusal, tampered payload SHA-256, lab digest refusal.
    assert_eq!(
        hub.stage_fragment(
            make_fragment(
                LivePreviewProfile::AvcRemux,
                1,
                b"audio-bytes".to_vec(),
                900_000_000,
                true,
                true
            ),
            TimestampNs(1_100_000_000),
            &pub_auth,
            || false,
        ),
        Err(FanoutError::AudioProhibited)
    );
    assert_eq!(
        hub.stage_fragment(
            make_fragment(
                LivePreviewProfile::AvcRemux,
                1,
                b"p-frame".to_vec(),
                900_000_000,
                false,
                false
            ),
            TimestampNs(1_100_000_000),
            &pub_auth,
            || false,
        ),
        Err(FanoutError::KeyframeRequired)
    );
    let mut bad_sha = make_fragment(
        LivePreviewProfile::AvcRemux,
        1,
        b"good".to_vec(),
        900_000_000,
        true,
        false,
    );
    bad_sha.payload_sha256 = ContentDigest::sha256(b"tampered");
    assert_eq!(
        hub.stage_fragment(bad_sha, TimestampNs(1_100_000_000), &pub_auth, || false),
        Err(FanoutError::MalformedFragment {
            field: "payload_sha256"
        })
    );
    let mut lab_frag = make_fragment(
        LivePreviewProfile::AvcRemux,
        1,
        b"lab".to_vec(),
        900_000_000,
        true,
        false,
    );
    lab_frag.source_root = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x77; 32]);
    assert_eq!(
        hub.stage_fragment(lab_frag, TimestampNs(1_100_000_000), &pub_auth, || false),
        Err(FanoutError::LaboratoryDigestRefused)
    );

    // 4. Stage valid fragment 1, test PublicationRootMismatch & StagingSlotOccupied & ReorderedFragment & ClockRegression.
    let f1 = make_fragment(
        LivePreviewProfile::AvcRemux,
        1,
        b"0123456789abcdefghij12345".to_vec(),
        1_000_000_000,
        true,
        false,
    );
    let root1 = f1.source_root;
    hub.stage_fragment(f1, TimestampNs(1_200_000_000), &pub_auth, || false)
        .expect("stage f1");
    assert_eq!(
        hub.publish_durable(
            ContentDigest::sha256(b"wrong-root"),
            TimestampNs(1_250_000_000),
            &pub_auth,
            || false,
        ),
        Err(FanoutError::PublicationRootMismatch)
    );
    assert_eq!(
        hub.stage_fragment(
            make_fragment(
                LivePreviewProfile::AvcRemux,
                2,
                b"second".to_vec(),
                1_200_000_000,
                true,
                false
            ),
            TimestampNs(1_260_000_000),
            &pub_auth,
            || false,
        ),
        Err(FanoutError::StagingSlotOccupied)
    );
    hub.publish_durable(root1, TimestampNs(1_300_000_000), &pub_auth, || false)
        .expect("publish f1");
    assert_eq!(
        hub.stage_fragment(
            make_fragment(
                LivePreviewProfile::AvcRemux,
                1,
                b"reorder".to_vec(),
                1_200_000_000,
                true,
                false
            ),
            TimestampNs(1_350_000_000),
            &pub_auth,
            || false,
        ),
        Err(FanoutError::ReorderedFragment)
    );
    assert_eq!(
        hub.publish_durable(root1, TimestampNs(1_299_999_999), &pub_auth, || false),
        Err(FanoutError::ClockRegression {
            previous: TimestampNs(1_350_000_000),
            observed: TimestampNs(1_299_999_999),
        })
    );

    // 5. Generation-pinned surface mismatch, stale generation rotation, client limit, byte budget & indeterminate unrefunded offer!
    let l1 = hub
        .subscribe(
            MediaSchedulingLane::Interactive,
            TimestampNs(50_000_000_000),
            TimestampNs(1_400_000_000),
            &view_auth,
        )
        .expect("l1");
    let _l2 = hub
        .subscribe(
            MediaSchedulingLane::Interactive,
            TimestampNs(50_000_000_000),
            TimestampNs(1_400_000_000),
            &view_auth,
        )
        .expect("l2");
    assert_eq!(
        hub.subscribe(
            MediaSchedulingLane::Interactive,
            TimestampNs(50_000_000_000),
            TimestampNs(1_400_000_000),
            &view_auth
        ),
        Err(FanoutError::SubscriberLimitReached)
    );
    let mut forged_lease = l1;
    forged_lease.leased_generation = Generation(999);
    assert_eq!(
        hub.poll_next(&forged_lease, TimestampNs(1_450_000_000), &view_auth),
        Err(FanoutError::SurfaceRefMismatch)
    );
    let stale_view = make_authority(FanoutAuthority::CAP_VIEW, 30, true);
    assert_eq!(
        hub.poll_next(&l1, TimestampNs(1_450_000_000), &stale_view),
        Err(FanoutError::StaleGeneration {
            leased: Generation(29),
            current: Generation(30)
        })
    );

    // Offer 12 bytes to l1, then mark subscriber indeterminate (ambiguous TCP write): unacked 12 bytes STAY charged!
    let offered = hub
        .offer_slice(&l1, 1, 0, 12, TimestampNs(1_500_000_000), &view_auth)
        .expect("offer 12");
    assert_eq!(offered.len(), 12);
    hub.mark_subscriber_indeterminate(&l1)
        .expect("mark indeterminate");
    assert_eq!(
        hub.ack_write(&l1, 1, 12, TimestampNs(1_510_000_000), &view_auth),
        Err(FanoutError::Indeterminate)
    );
    assert!(hub.disconnect(l1.subscriber_id));

    // 6. Crash/restart checkpoint preserves charged bytes (12) and next_sequence (2); tampered checkpoint fails closed!
    let cp = hub.export_checkpoint();
    assert_eq!(cp.total_charged_bytes, 12);
    assert_eq!(cp.total_written_bytes, 0);
    assert_eq!(cp.next_sequence, 2);
    let mut tampered_cp = cp.clone();
    tampered_cp.total_charged_bytes = 0;
    assert_eq!(
        LivePreviewFanoutHub::restore_from_checkpoint(
            f_pol.clone(),
            &H264_CONTRACT,
            p_pol.clone(),
            TimestampNs(1_600_000_000),
            &pub_auth,
            &tampered_cp,
        )
        .unwrap_err(),
        FanoutError::CorruptCheckpoint
    );
    let restored = LivePreviewFanoutHub::restore_from_checkpoint(
        f_pol.clone(),
        &H264_CONTRACT,
        p_pol.clone(),
        TimestampNs(1_600_000_000),
        &pub_auth,
        &cp,
    )
    .expect("restore");
    assert_eq!(restored.export_checkpoint().total_charged_bytes, 12);
    assert_eq!(restored.resident_fragments(), 0); // disposable preview bytes never replayed as stale live!

    // 7. Cooperative cancellation -> cancelled drain -> post-drain refusal; admin Quarantine & Indeterminate fencing!
    let mut cancel_hub = LivePreviewFanoutHub::new(
        f_pol.clone(),
        &H264_CONTRACT,
        p_pol.clone(),
        60,
        TimestampNs(1_000_000_000),
        &pub_auth,
    )
    .expect("cancel hub");
    assert_eq!(
        cancel_hub.stage_fragment(
            make_fragment(
                LivePreviewProfile::AvcRemux,
                1,
                b"cancel".to_vec(),
                900_000_000,
                true,
                false
            ),
            TimestampNs(1_100_000_000),
            &pub_auth,
            || true,
        ),
        Err(FanoutError::Cancelled)
    );
    assert_eq!(cancel_hub.state(), FanoutState::Cancelled);
    let c_audit = cancel_hub
        .drain(TimestampNs(1_200_000_000), &pub_auth)
        .expect("drain cancelled");
    assert_eq!(c_audit.terminal_state, FanoutState::Cancelled);
    assert_eq!(
        cancel_hub.drain(TimestampNs(1_300_000_000), &pub_auth),
        Err(FanoutError::AlreadyClosed)
    );

    assert_eq!(hub.quarantine(&pub_auth), Err(FanoutError::Unauthorized));
    hub.mark_hub_indeterminate(&admin_auth)
        .expect("hub indeterminate");
    assert_eq!(hub.state(), FanoutState::Indeterminate);
    hub.quarantine(&admin_auth).expect("quarantine");
    assert_eq!(hub.state(), FanoutState::Quarantined);
    assert_eq!(
        hub.drain(TimestampNs(1_700_000_000), &admin_auth),
        Err(FanoutError::Quarantined)
    );

    emit_caplog(
        "fss_057_faults_audio_off_stale_surface_tamper_indeterminate_cancel_crash_restart",
        start,
        "{\"fault_classes_verified\":12,\"unacked_bytes_preserved\":12,\"checkpoint_parity\":true}",
        "{\"fault_classes_verified\":12,\"unacked_bytes_preserved\":12,\"checkpoint_parity\":true}",
        &c_audit.audit_digest().to_text(),
    );
}
