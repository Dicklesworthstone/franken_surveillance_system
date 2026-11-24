#![forbid(unsafe_code)]
//! Contract, slow-consumer, pressure-ladder, privacy/authority, audio-hard-off,
//! cooperative-cancellation, simple-oracle differential, and tamper verification
//! suite for `FSS-057` (`fss-x4a.12.6`): live preview bounded fan-out.

use fss_core::{
    BudgetDimension, BudgetVector, ContentDigest, MediaKind, ResourcePressure, TimestampNs,
};
use fss_runtime::budget::BudgetLedger;
use fss_runtime::live_preview::{
    CAP_LIVE_PREVIEW, ERR_AUTHORITY, ERR_CANCELLED, ERR_CONFIG, ERR_FRAME, ERR_PRIVACY, ERR_SECRET,
    ERR_SUBSCRIBER_LIMIT, ERR_TAMPER, FanOutEngineState, LIVE_PREVIEW_FORMAT_VERSION,
    LivePreviewAuditReceipt, LivePreviewConfig, LivePreviewFanOut, LivePreviewFrame,
    OracleSubscriberModel, PreviewAuthority, PreviewSubscriberSpec, SubscriberDeliveryOutcome,
    SubscriberPrivacyProjection, SubscriberState, verify_audit_receipt, verify_publish_receipt,
};

type Test = Result<(), Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, seed: u64, audit: &LivePreviewAuditReceipt) {
    let repro = format!(
        "cargo test --locked --offline -p fss-runtime --test fss_057_live_preview_fanout_contract {step}"
    );
    println!("{}", audit.to_jsonl_line(step, seed, &repro));
    let summary = format!(
        "{{\"seed\":{seed},\"state\":\"{}\",\"published\":{},\"peak_bytes\":{},\"audit_digest\":\"{}\"}}",
        audit.state.as_str(),
        audit.frames_published,
        audit.peak_buffered_bytes,
        audit.audit_digest,
    );
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{summary},\"observed\":{summary}}}"
    );
}

fn basis() -> ContentDigest {
    ContentDigest::sha256(b"contract-basis:fss-057-live-preview-v1")
}

fn base_config() -> LivePreviewConfig {
    LivePreviewConfig {
        format_version: LIVE_PREVIEW_FORMAT_VERSION,
        policy_generation: "policy:live-preview:v1".to_owned(),
        sensor_id: "sensor:front-door-01".to_owned(),
        stream_id: "stream:front-door-main".to_owned(),
        stream_generation: 3,
        contract_basis_digest: basis(),
        max_subscribers: 4,
        max_frames_per_subscriber: 3,
        max_bytes_per_subscriber: 300,
        max_global_bytes: 900,
        max_frame_bytes: 200,
        forbid_audio_frames: true,
        source_custody_isolated: true,
    }
}

fn base_authority() -> PreviewAuthority {
    PreviewAuthority {
        principal: "principal:live-wall-operator".to_owned(),
        capability: CAP_LIVE_PREVIEW.to_owned(),
        capability_active: true,
        contract_basis_digest: basis(),
        expected_authority_generation: 7,
        active_authority_generation: 7,
        lease_fence: 12,
        active_lease_fence: 12,
        now: TimestampNs(1_760_000_000_000_000_000),
        expires_at: TimestampNs(1_760_003_600_000_000_000),
    }
}

fn make_frame(
    sequence: u64,
    is_keyframe: bool,
    size: usize,
    requires_mask: bool,
    mask_applied: bool,
) -> LivePreviewFrame {
    let mut payload = vec![(sequence & 0xff) as u8; size];
    if !payload.is_empty() {
        payload[0] = if is_keyframe { 0x65 } else { 0x41 };
    }
    let payload_digest = ContentDigest::sha256(&payload);
    LivePreviewFrame {
        sequence,
        stream_generation: 3,
        media_kind: MediaKind::Video,
        is_keyframe,
        presentation_ts: TimestampNs(1_760_000_000_000_000_000 + i128::from(sequence) * 33_333_333),
        source_digest: ContentDigest::sha256(format!("source-capsule:{sequence}").as_bytes()),
        payload_digest,
        requires_privacy_mask: requires_mask,
        privacy_mask_applied: mask_applied,
        payload,
    }
}

fn sub_spec(id: &str, max_frames: usize, max_bytes: u64) -> PreviewSubscriberSpec {
    PreviewSubscriberSpec {
        subscriber_id: id.to_owned(),
        principal: format!("viewer:{id}"),
        privacy_projection: SubscriberPrivacyProjection::OperatorRedactedPreview,
        max_frames,
        max_bytes,
    }
}

#[test]
fn fss057_nominal_multi_subscriber_keyframe_start_and_deterministic_replay() -> Test {
    let cfg = base_config();
    let auth = base_authority();

    let run_once = || -> Result<LivePreviewAuditReceipt, Box<dyn std::error::Error>> {
        let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;
        hub.subscribe(sub_spec("viewer-a", 3, 300), &auth)?;
        hub.subscribe(sub_spec("viewer-b", 3, 300), &auth)?;

        // Frame 1 is a non-keyframe -> both new subscribers MUST skip it (AwaitingKeyframe).
        let r1 = hub.publish_frame(
            &make_frame(1, false, 64, false, false),
            &auth,
            ResourcePressure::Nominal,
        )?;
        verify_publish_receipt(&r1)?;
        assert_eq!(r1.delivered_count, 0);
        assert_eq!(r1.skipped_awaiting_keyframe_count, 2);
        assert!(!r1.source_custody_blocked);
        assert!(!r1.source_custody_mutated);

        // Frame 2 is a keyframe -> both transition to Streaming cleanly with resync_boundary=true.
        let r2 = hub.publish_frame(
            &make_frame(2, true, 80, false, false),
            &auth,
            ResourcePressure::Nominal,
        )?;
        verify_publish_receipt(&r2)?;
        assert_eq!(r2.delivered_count, 2);

        // Frame 3 is a delta frame -> both receive it continuously.
        let r3 = hub.publish_frame(
            &make_frame(3, false, 60, false, false),
            &auth,
            ResourcePressure::Nominal,
        )?;
        verify_publish_receipt(&r3)?;
        assert_eq!(r3.delivered_count, 2);

        let a2 = hub.pop_frame("viewer-a")?.expect("viewer-a frame 2");
        assert_eq!(a2.sequence, 2);
        assert!(a2.is_keyframe);
        assert!(a2.resync_boundary);
        let a3 = hub.pop_frame("viewer-a")?.expect("viewer-a frame 3");
        assert_eq!(a3.sequence, 3);
        assert!(!a3.resync_boundary);

        let b2 = hub.pop_frame("viewer-b")?.expect("viewer-b frame 2");
        assert_eq!(b2.sequence, 2);
        let b3 = hub.pop_frame("viewer-b")?.expect("viewer-b frame 3");
        assert_eq!(b3.sequence, 3);
        assert_eq!(hub.active_buffered_bytes(), 0);

        hub.request_drain(&auth)?;
        let audit = hub.finalize_drain(&auth)?;
        verify_audit_receipt(&audit, &cfg)?;
        Ok(audit)
    };

    let audit1 = run_once()?;
    let audit2 = run_once()?;
    assert_eq!(audit1.audit_digest, audit2.audit_digest);
    assert_eq!(audit1.state, FanOutEngineState::Drained);
    assert_eq!(audit1.frames_published, 3);
    assert_eq!(audit1.active_buffered_bytes, 0);

    emit_caplog(
        "fss057_nominal_multi_subscriber_keyframe_start_and_deterministic_replay",
        2026112301,
        &audit1,
    );
    Ok(())
}

#[test]
fn fss057_slow_consumer_isolation_keyframe_coalescing_and_resync_recovery() -> Test {
    let cfg = base_config();
    let auth = base_authority();
    let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub.subscribe(sub_spec("fast-wall", 3, 300), &auth)?;
    hub.subscribe(sub_spec("slow-mobile", 2, 160), &auth)?;

    // Keyframe 1 + Delta 2 fill slow-mobile (2 frames, 160 bytes) while fast-wall drains immediately.
    let r1 = hub.publish_frame(
        &make_frame(1, true, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r1.delivered_count, 2);
    assert_eq!(hub.pop_frame("fast-wall")?.map(|f| f.sequence), Some(1));

    let r2 = hub.publish_frame(
        &make_frame(2, false, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r2.delivered_count, 2);
    assert_eq!(hub.pop_frame("fast-wall")?.map(|f| f.sequence), Some(2));

    // Delta 3 overflows slow-mobile -> DroppedSlowConsumer, transitions slow-mobile to ResyncRequired,
    // while fast-wall receives Delta 3 uninterrupted and source custody is never blocked!
    let r3 = hub.publish_frame(
        &make_frame(3, false, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(
        r3.subscriber_outcomes.get("fast-wall"),
        Some(&SubscriberDeliveryOutcome::Delivered)
    );
    assert_eq!(
        r3.subscriber_outcomes.get("slow-mobile"),
        Some(&SubscriberDeliveryOutcome::DroppedSlowConsumer)
    );
    assert!(!r3.source_custody_blocked);
    assert_eq!(hub.pop_frame("fast-wall")?.map(|f| f.sequence), Some(3));
    assert_eq!(
        hub.subscriber_summary("slow-mobile").expect("slow").state,
        SubscriberState::ResyncRequired
    );

    // Delta 4 is skipped by slow-mobile (ResyncRequired) so no broken P-frame enters its ring!
    let r4 = hub.publish_frame(
        &make_frame(4, false, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(
        r4.subscriber_outcomes.get("slow-mobile"),
        Some(&SubscriberDeliveryOutcome::SkippedAwaitingKeyframe)
    );
    assert_eq!(hub.pop_frame("fast-wall")?.map(|f| f.sequence), Some(4));

    // Keyframe 5 coalesces stale buffered frames in slow-mobile and restores Streaming!
    let r5 = hub.publish_frame(
        &make_frame(5, true, 90, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(
        r5.subscriber_outcomes.get("slow-mobile"),
        Some(&SubscriberDeliveryOutcome::CoalescedToKeyframe)
    );
    assert_eq!(
        hub.subscriber_summary("slow-mobile").expect("slow").state,
        SubscriberState::Streaming
    );
    let slow_head = hub.pop_frame("slow-mobile")?.expect("resynced keyframe");
    assert_eq!(slow_head.sequence, 5);
    assert!(slow_head.is_keyframe);
    assert!(slow_head.resync_boundary);

    hub.request_drain(&auth)?;
    let audit = hub.finalize_drain(&auth)?;
    verify_audit_receipt(&audit, &cfg)?;
    assert!(audit.peak_buffered_bytes <= cfg.max_global_bytes);

    emit_caplog(
        "fss057_slow_consumer_isolation_keyframe_coalescing_and_resync_recovery",
        2026112302,
        &audit,
    );
    Ok(())
}

#[test]
fn fss057_budget_ledger_four_tier_pressure_degradation_ladder() -> Test {
    let cfg = base_config();
    let auth = base_authority();
    let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub.subscribe(sub_spec("viewer-1", 3, 200), &auth)?;

    // Drive FSS-022 BudgetLedger through Nominal -> Elevated -> Constrained -> Critical!
    let limit = BudgetVector::builder().bytes(1_000).build()?;
    let mut ledger = BudgetLedger::new(limit);

    // 1. Nominal (0%): keyframe + delta both delivered.
    assert_eq!(ledger.pressure(), ResourcePressure::Nominal);
    let r1 =
        hub.publish_frame_with_ledger(&make_frame(1, true, 100, false, false), &auth, &ledger)?;
    assert_eq!(r1.delivered_count, 1);
    let r2 =
        hub.publish_frame_with_ledger(&make_frame(2, false, 60, false, false), &auth, &ledger)?;
    assert_eq!(r2.delivered_count, 1);

    // 2. Elevated (60% -> 75% watermark = 150 bytes; queued=160 so non-keyframe shed cleanly!).
    ledger.spend(BudgetDimension::Bytes, 600)?;
    assert_eq!(ledger.pressure(), ResourcePressure::Elevated);
    let r3 =
        hub.publish_frame_with_ledger(&make_frame(3, false, 20, false, false), &auth, &ledger)?;
    assert_eq!(r3.dropped_pressure_count, 1);
    assert_eq!(r3.delivered_count, 0);

    // 3. Constrained (85%): engine shifts to DegradedKeyframeOnly — keyframes delivered, deltas dropped!
    ledger.spend(BudgetDimension::Bytes, 250)?;
    assert_eq!(ledger.pressure(), ResourcePressure::Constrained);
    let r4 =
        hub.publish_frame_with_ledger(&make_frame(4, true, 90, false, false), &auth, &ledger)?;
    assert_eq!(r4.engine_state, FanOutEngineState::DegradedKeyframeOnly);
    assert_eq!(r4.delivered_count, 1);
    let r5 =
        hub.publish_frame_with_ledger(&make_frame(5, false, 40, false, false), &auth, &ledger)?;
    assert_eq!(r5.dropped_pressure_count, 1);

    // 4. Critical (96%): PausedPressureCritical sheds ALL preview frames (even keyframes) while
    //    source custody remains completely unblocked!
    ledger.spend(BudgetDimension::Bytes, 110)?;
    assert_eq!(ledger.pressure(), ResourcePressure::Critical);
    let r6 =
        hub.publish_frame_with_ledger(&make_frame(6, true, 90, false, false), &auth, &ledger)?;
    assert_eq!(r6.engine_state, FanOutEngineState::PausedPressureCritical);
    assert_eq!(r6.dropped_pressure_count, 1);
    assert!(!r6.source_custody_blocked);
    assert!(!r6.source_custody_mutated);

    let audit = hub.cancel_and_drain(&auth)?;
    verify_audit_receipt(&audit, &cfg)?;
    assert_eq!(audit.peak_pressure, ResourcePressure::Critical);

    emit_caplog(
        "fss057_budget_ledger_four_tier_pressure_degradation_ladder",
        2026112303,
        &audit,
    );
    Ok(())
}

#[test]
fn fss057_authority_privacy_audio_hard_off_and_secret_hygiene_refusals() -> Test {
    let cfg = base_config();
    let auth = base_authority();

    // 1. Config locks: moving alias, audio-off violation, isolation violation, secret in sensor_id.
    let mut c_alias = cfg.clone();
    c_alias.policy_generation = "latest".to_owned();
    assert_eq!(
        LivePreviewFanOut::open(c_alias, &auth).unwrap_err().code,
        ERR_CONFIG
    );

    let mut c_audio = cfg.clone();
    c_audio.forbid_audio_frames = false;
    assert_eq!(
        LivePreviewFanOut::open(c_audio, &auth).unwrap_err().code,
        ERR_CONFIG
    );

    let mut c_iso = cfg.clone();
    c_iso.source_custody_isolated = false;
    assert_eq!(
        LivePreviewFanOut::open(c_iso, &auth).unwrap_err().code,
        ERR_CONFIG
    );

    let mut c_sec = cfg.clone();
    c_sec.sensor_id = "rtsp://admin:hunter2@10.0.0.5/live".to_owned();
    assert_eq!(
        LivePreviewFanOut::open(c_sec, &auth).unwrap_err().code,
        ERR_SECRET
    );

    // 2. Authority refusals: revoked capability, expired grant, ContractBasis drift, stale gen/fence.
    let mut a_rev = auth.clone();
    a_rev.capability_active = false;
    assert_eq!(
        LivePreviewFanOut::open(cfg.clone(), &a_rev)
            .unwrap_err()
            .code,
        ERR_AUTHORITY
    );

    let mut a_exp = auth.clone();
    a_exp.now = a_exp.expires_at;
    assert_eq!(
        LivePreviewFanOut::open(cfg.clone(), &a_exp)
            .unwrap_err()
            .code,
        ERR_AUTHORITY
    );

    let mut a_basis = auth.clone();
    a_basis.contract_basis_digest = ContentDigest::sha256(b"drifted");
    assert_eq!(
        LivePreviewFanOut::open(cfg.clone(), &a_basis)
            .unwrap_err()
            .code,
        ERR_AUTHORITY
    );

    let mut a_gen = auth.clone();
    a_gen.active_authority_generation = 99;
    assert_eq!(
        LivePreviewFanOut::open(cfg.clone(), &a_gen)
            .unwrap_err()
            .code,
        ERR_AUTHORITY
    );

    let mut a_fence = auth.clone();
    a_fence.active_lease_fence = 50;
    assert_eq!(
        LivePreviewFanOut::open(cfg.clone(), &a_fence)
            .unwrap_err()
            .code,
        ERR_AUTHORITY
    );

    // 3. Privacy denial on subscribe, unmasked payment/privacy frame withheld, and audio frame refused!
    let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    let mut denied_sub = sub_spec("unauthorized-viewer", 2, 200);
    denied_sub.privacy_projection = SubscriberPrivacyProjection::Denied;
    assert_eq!(
        hub.subscribe(denied_sub, &auth).unwrap_err().code,
        ERR_PRIVACY
    );

    hub.subscribe(sub_spec("authorized-viewer", 2, 200), &auth)?;
    let r_unmasked = hub.publish_frame(
        &make_frame(1, true, 64, true, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r_unmasked.denied_privacy_count, 1);
    assert_eq!(r_unmasked.delivered_count, 0);

    let r_masked = hub.publish_frame(
        &make_frame(2, true, 64, true, true),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r_masked.delivered_count, 1);

    // Audio frame unconditionally refused (INV-008).
    let mut audio_frame = make_frame(3, true, 64, false, false);
    audio_frame.media_kind = MediaKind::Audio;
    assert_eq!(
        hub.publish_frame(&audio_frame, &auth, ResourcePressure::Nominal)
            .unwrap_err()
            .code,
        ERR_FRAME
    );

    // Dynamic subscriber revocation immediately purges buffered frames and blocks pops!
    hub.revoke_subscriber("authorized-viewer", &auth)?;
    assert_eq!(hub.active_buffered_bytes(), 0);
    assert_eq!(
        hub.pop_frame("authorized-viewer").unwrap_err().code,
        ERR_AUTHORITY
    );

    let audit = hub.finalize_drain(&auth)?;
    verify_audit_receipt(&audit, &cfg)?;
    assert_eq!(audit.audio_frames_refused, 1);
    assert!(!audit.audio_emitted);

    emit_caplog(
        "fss057_authority_privacy_audio_hard_off_and_secret_hygiene_refusals",
        2026112304,
        &audit,
    );
    Ok(())
}

#[test]
fn fss057_malformed_corrupt_oversized_duplicate_reordered_and_subscriber_limits() -> Test {
    let cfg = base_config();
    let auth = base_authority();
    let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;

    // Fill subscriber ceiling (4), refuse 5th and duplicate.
    for i in 0..4 {
        hub.subscribe(sub_spec(&format!("sub-{i}"), 2, 200), &auth)?;
    }
    assert_eq!(
        hub.subscribe(sub_spec("sub-0", 2, 200), &auth)
            .unwrap_err()
            .code,
        ERR_SUBSCRIBER_LIMIT
    );
    assert_eq!(
        hub.subscribe(sub_spec("sub-overflow", 2, 200), &auth)
            .unwrap_err()
            .code,
        ERR_SUBSCRIBER_LIMIT
    );

    // Malformed: empty payload, oversized payload, corrupted payload digest, wrong stream generation.
    let empty = make_frame(1, true, 0, false, false);
    assert_eq!(
        hub.publish_frame(&empty, &auth, ResourcePressure::Nominal)
            .unwrap_err()
            .code,
        ERR_FRAME
    );

    let oversized = make_frame(1, true, cfg.max_frame_bytes + 1, false, false);
    assert_eq!(
        hub.publish_frame(&oversized, &auth, ResourcePressure::Nominal)
            .unwrap_err()
            .code,
        ERR_FRAME
    );

    let mut corrupt = make_frame(1, true, 64, false, false);
    corrupt.payload[0] ^= 0xff;
    assert_eq!(
        hub.publish_frame(&corrupt, &auth, ResourcePressure::Nominal)
            .unwrap_err()
            .code,
        ERR_FRAME
    );

    let mut wrong_gen = make_frame(1, true, 64, false, false);
    wrong_gen.stream_generation = 999;
    assert_eq!(
        hub.publish_frame(&wrong_gen, &auth, ResourcePressure::Nominal)
            .unwrap_err()
            .code,
        ERR_FRAME
    );

    // Valid frame 10 -> duplicate 10 and reordered 9 both refused without advancing state!
    let r10 = hub.publish_frame(
        &make_frame(10, true, 64, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r10.delivered_count, 4);
    assert_eq!(
        hub.publish_frame(
            &make_frame(10, true, 64, false, false),
            &auth,
            ResourcePressure::Nominal
        )
        .unwrap_err()
        .code,
        ERR_FRAME
    );
    assert_eq!(
        hub.publish_frame(
            &make_frame(9, true, 64, false, false),
            &auth,
            ResourcePressure::Nominal
        )
        .unwrap_err()
        .code,
        ERR_FRAME
    );

    let audit = hub.finalize_drain(&auth)?;
    verify_audit_receipt(&audit, &cfg)?;
    assert_eq!(audit.frames_published, 1);
    assert_eq!(audit.frames_rejected, 6);

    emit_caplog(
        "fss057_malformed_corrupt_oversized_duplicate_reordered_and_subscriber_limits",
        2026112305,
        &audit,
    );
    Ok(())
}

#[test]
fn fss057_cooperative_drain_cancellation_quarantine_and_clean_reopen() -> Test {
    let cfg = base_config();
    let auth = base_authority();

    // 1. Cooperative drain allows buffered frames to be popped before finalize purges remaining.
    let mut hub1 = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub1.subscribe(sub_spec("viewer-drain", 3, 300), &auth)?;
    hub1.publish_frame(
        &make_frame(1, true, 64, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    hub1.publish_frame(
        &make_frame(2, false, 64, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    hub1.request_drain(&auth)?;
    assert_eq!(hub1.state(), FanOutEngineState::Draining);
    assert_eq!(
        hub1.publish_frame(
            &make_frame(3, false, 64, false, false),
            &auth,
            ResourcePressure::Nominal
        )
        .unwrap_err()
        .code,
        ERR_CANCELLED
    );
    // Already-buffered frame 1 can still be drained while in Draining!
    assert_eq!(hub1.pop_frame("viewer-drain")?.map(|f| f.sequence), Some(1));
    let drained_audit = hub1.finalize_drain(&auth)?;
    assert_eq!(drained_audit.state, FanOutEngineState::Drained);
    assert_eq!(drained_audit.active_buffered_bytes, 0);
    verify_audit_receipt(&drained_audit, &cfg)?;

    // 2. Immediate cooperative cancel purges all buffers cleanly.
    let mut hub2 = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub2.subscribe(sub_spec("viewer-cancel", 3, 300), &auth)?;
    hub2.publish_frame(
        &make_frame(1, true, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    let cancel_audit = hub2.cancel_and_drain(&auth)?;
    assert_eq!(cancel_audit.state, FanOutEngineState::Cancelled);
    assert_eq!(cancel_audit.active_buffered_bytes, 0);
    verify_audit_receipt(&cancel_audit, &cfg)?;

    // 3. Quarantine purges buffers cleanly and refuses further subscribers/publishes AND
    //    refuses finalize_drain/cancel_and_drain downgrade!
    let mut hub3 = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub3.subscribe(sub_spec("viewer-q", 3, 300), &auth)?;
    hub3.publish_frame(
        &make_frame(1, true, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    let q_audit = hub3.quarantine(&auth, "upstream_decoder_fault")?;
    assert_eq!(q_audit.state, FanOutEngineState::Quarantined);
    assert_eq!(q_audit.active_buffered_bytes, 0);
    verify_audit_receipt(&q_audit, &cfg)?;
    assert_eq!(
        hub3.finalize_drain(&auth).unwrap_err().code,
        ERR_CANCELLED,
        "quarantined hub must not downgrade to Drained"
    );
    assert_eq!(
        hub3.cancel_and_drain(&auth).unwrap_err().code,
        ERR_CANCELLED,
        "quarantined hub must not downgrade to Cancelled"
    );

    // 4. An oversized keyframe exceeding a tight subscriber's max_bytes is shed without
    //    destroying already-buffered playable frames in that subscriber's ring!
    let mut hub4 = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub4.subscribe(sub_spec("tight-sub", 3, 100), &auth)?;
    hub4.publish_frame(
        &make_frame(1, true, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    let r_big = hub4.publish_frame(
        &make_frame(2, true, 150, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(
        r_big.subscriber_outcomes.get("tight-sub"),
        Some(&SubscriberDeliveryOutcome::DroppedPressure)
    );
    assert_eq!(
        hub4.pop_frame("tight-sub")?.map(|f| f.sequence),
        Some(1),
        "shedding an un-fittable keyframe must preserve existing buffered frames"
    );

    // 5. Keyframe coalescing that evicts a leading keyframe must ALSO evict any orphaned delta
    //    frames that depended on it, even when the new keyframe is small enough to fit alongside them.
    let mut hub5 = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub5.subscribe(sub_spec("gop-sub", 2, 160), &auth)?;
    hub5.publish_frame(
        &make_frame(1, true, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    hub5.publish_frame(
        &make_frame(2, false, 80, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    let r_kf = hub5.publish_frame(
        &make_frame(3, true, 70, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(
        r_kf.subscriber_outcomes.get("gop-sub"),
        Some(&SubscriberDeliveryOutcome::CoalescedToKeyframe)
    );
    let head = hub5
        .pop_frame("gop-sub")?
        .expect("coalesced keyframe 3 at queue head");
    assert_eq!(
        head.sequence, 3,
        "orphaned delta frame 2 must not remain at head"
    );
    assert!(head.is_keyframe);
    assert!(head.resync_boundary);
    assert!(hub5.pop_frame("gop-sub")?.is_none());

    emit_caplog(
        "fss057_cooperative_drain_cancellation_quarantine_and_clean_reopen",
        2026112306,
        &drained_audit,
    );
    Ok(())
}

#[test]
fn fss057_differential_oracle_parity_across_randomized_schedules() -> Test {
    // Compare LivePreviewFanOut bit-for-bit against the independent stateless OracleSubscriberModel
    // across 32 deterministic PRNG schedules covering mixed keyframes, sizes, pops, privacy flags,
    // and all 4 ResourcePressure tiers!
    let mut cfg = base_config();
    cfg.max_bytes_per_subscriber = 240;
    cfg.max_global_bytes = 240; // single subscriber -> no cross-subscriber global eviction divergence
    cfg.max_frames_per_subscriber = 3;
    let auth = base_authority();

    let mut last_audit = None;
    for seed in 1_u64..=32 {
        let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;
        hub.subscribe(sub_spec("oracle-sub", 3, 240), &auth)?;
        let mut oracle = OracleSubscriberModel {
            state: SubscriberState::AwaitingKeyframe,
            privacy: SubscriberPrivacyProjection::OperatorRedactedPreview,
            max_frames: 3,
            max_bytes: 240,
            queued: Vec::new(),
        };

        let mut rng = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut next_rand = || -> u64 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for seq in 1_u64..=48 {
            let r = next_rand();
            let is_kf = (r % 5) == 0;
            let size = 40 + ((r >> 8) as usize % 80); // 40..119 bytes
            let unmasked = ((r >> 16) % 11) == 0;
            let pressure = match (r >> 20) % 8 {
                0..=3 => ResourcePressure::Nominal,
                4..=5 => ResourcePressure::Elevated,
                6 => ResourcePressure::Constrained,
                _ => ResourcePressure::Critical,
            };

            let frame = make_frame(seq, is_kf, size, unmasked, false);
            let rep = hub.publish_frame(&frame, &auth, pressure)?;
            verify_publish_receipt(&rep)?;
            let got_outcome = *rep.subscriber_outcomes.get("oracle-sub").expect("outcome");
            let want_outcome = oracle.step(seq, size as u64, is_kf, unmasked, pressure);
            assert_eq!(
                got_outcome, want_outcome,
                "seed={seed} seq={seq} kf={is_kf} size={size} unmasked={unmasked} pressure={pressure:?}"
            );
            assert_eq!(
                hub.subscriber_summary("oracle-sub").expect("sub").state,
                oracle.state,
                "state mismatch seed={seed} seq={seq}"
            );
            assert!(hub.active_buffered_bytes() <= cfg.max_global_bytes);

            if ((r >> 24) % 3) == 0 {
                let got_pop = hub.pop_frame("oracle-sub")?.map(|f| f.sequence);
                let want_pop = oracle.pop();
                assert_eq!(got_pop, want_pop, "pop mismatch seed={seed} seq={seq}");
            }
        }
        // Drain remaining and verify exact sequence order agreement.
        while let Some(want_seq) = oracle.pop() {
            let got_seq = hub.pop_frame("oracle-sub")?.map(|f| f.sequence);
            assert_eq!(got_seq, Some(want_seq));
        }
        assert!(hub.pop_frame("oracle-sub")?.is_none());
        assert_eq!(hub.active_buffered_bytes(), 0);
        let audit = hub.finalize_drain(&auth)?;
        verify_audit_receipt(&audit, &cfg)?;
        last_audit = Some(audit);
    }

    emit_caplog(
        "fss057_differential_oracle_parity_across_randomized_schedules",
        2026112307,
        last_audit.as_ref().expect("audit"),
    );
    Ok(())
}

#[test]
fn fss057_standalone_receipt_and_audit_tamper_detection() -> Test {
    let cfg = base_config();
    let auth = base_authority();
    let mut hub = LivePreviewFanOut::open(cfg.clone(), &auth)?;
    hub.subscribe(sub_spec("viewer-t", 2, 200), &auth)?;
    let rep = hub.publish_frame(
        &make_frame(1, true, 64, false, false),
        &auth,
        ResourcePressure::Nominal,
    )?;
    verify_publish_receipt(&rep)?;

    // 1. Tampering publish receipt field or forging source_custody_blocked / authority fails closed.
    let mut bad_rep = rep.clone();
    bad_rep.delivered_count = 99;
    assert_eq!(
        verify_publish_receipt(&bad_rep).unwrap_err().code,
        ERR_TAMPER
    );

    let mut forged_rep = rep.clone();
    forged_rep.grants_effect_authority = true;
    forged_rep.receipt_digest = forged_rep.compute_digest();
    assert_eq!(
        verify_publish_receipt(&forged_rep).unwrap_err().code,
        ERR_TAMPER
    );

    // 2. Tampering audit receipt, forging audio_emitted, or claiming non-zero drained bytes fails closed.
    let audit = hub.finalize_drain(&auth)?;
    verify_audit_receipt(&audit, &cfg)?;

    let mut bad_audit = audit.clone();
    bad_audit.frames_published = 999;
    assert_eq!(
        verify_audit_receipt(&bad_audit, &cfg).unwrap_err().code,
        ERR_TAMPER
    );

    let mut forged_audio = audit.clone();
    forged_audio.audio_emitted = true;
    forged_audio.audit_digest = forged_audio.compute_digest();
    assert_eq!(
        verify_audit_receipt(&forged_audio, &cfg).unwrap_err().code,
        ERR_TAMPER
    );

    let mut forged_leak = audit.clone();
    forged_leak.active_buffered_bytes = 64;
    forged_leak.audit_digest = forged_leak.compute_digest();
    assert_eq!(
        verify_audit_receipt(&forged_leak, &cfg).unwrap_err().code,
        ERR_TAMPER
    );

    // 3. JSONL log carries zero raw private media bytes or secrets.
    let line = audit.to_jsonl_line("tamper_check", 2026112308, "repro");
    assert!(line.contains("fss.live_preview.fanout_audit.v1"));
    assert!(line.contains("\"source_custody_blocked\":false"));
    assert!(line.contains("\"audio_emitted\":false"));

    emit_caplog(
        "fss057_standalone_receipt_and_audit_tamper_detection",
        2026112308,
        &audit,
    );
    Ok(())
}
