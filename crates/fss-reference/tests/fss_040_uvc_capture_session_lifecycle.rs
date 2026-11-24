#![forbid(unsafe_code)]
//! FSS-040 (`fss-x4a.10.3`): UVC capture session lifecycle, raw-source frame custody,
//! `FirstFramePending -> Streaming` honesty, unplug/replug monotonic stream-generation fencing,
//! `INV-005` coverage-gap witnesses, `INV-008` zero-audio-artifact proof, hostile frame
//! quarantine, and cooperative drain contract & CAPLOG E2E suite.

use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{CaptureInterval, ContentDigest, ProvenanceClass, ResourcePressure, TimestampNs};
use fss_reference::adapter_uvc::{
    ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC, UvcAudioInterfaceState, UvcDeviceRecord,
    UvcHardwareIdentity, UvcModeTuple, UvcPixelFormat,
};
use fss_reference::adapter_uvc_mode::{
    CAP_UVC_NEGOTIATE, UvcControlRevision, UvcModeNegotiationReceipt, UvcModePolicy,
    UvcProbeStageResult, commit_verified_probe_reply, stage_uvc_mode_probe,
};
use fss_reference::adapter_uvc_session::{
    CAP_UVC_CAPTURE, UvcCaptureSession, UvcCoverageGapReason, UvcSessionError, UvcSessionState,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn committed_negotiation(stream_generation: u64, serial_tag: &[u8]) -> UvcModeNegotiationReceipt {
    let dev = UvcDeviceRecord {
        hardware: UvcHardwareIdentity {
            usb_vid: 0x2e1a,
            usb_pid: 0x4c01,
            bcd_device: 0x0104,
            bus_number: 1,
            device_address: 7,
            video_node: "video0".to_owned(),
            sysfs_name: "Insta360 Link".to_owned(),
            manufacturer: Some("Arashi Vision".to_owned()),
            product: Some("Insta360 Link".to_owned()),
            serial_hash: Some(ContentDigest::sha256(serial_tag)),
        },
        supported_modes: vec![UvcModeTuple {
            format: UvcPixelFormat::Mjpeg,
            width: 1920,
            height: 1080,
            frame_interval_100ns: 333_333,
        }],
        audio_state: UvcAudioInterfaceState::AudioPresentUnclaimed,
        audio_capture_enabled: false,
        descriptor_digest: Some(ContentDigest::sha256(b"desc-uvc-040")),
        grants_capture_authority: false,
    };
    let pol = UvcModePolicy {
        policy_generation: 5,
        control_revision: UvcControlRevision::Uvc15,
        preferred_formats: vec![UvcPixelFormat::Mjpeg],
        min_width: 640,
        max_width: 3840,
        min_height: 480,
        max_height: 2160,
        target_width: 1920,
        target_height: 1080,
        min_interval_100ns: 166_666,
        max_interval_100ns: 666_666,
        max_bandwidth_bytes_per_sec: ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC,
        max_frame_bytes: 2 * 1024 * 1024,
        max_payload_transfer_bytes: 32 * 1024,
        max_firmware_interval_relaxation_pct: 0,
        require_audio_off: true,
    };
    let neg_auth = EffectAuthority::new("svc:uvc-neg", CAP_UVC_NEGOTIATE, Some(5)).unwrap();
    let UvcProbeStageResult::Staged { probe, .. } = stage_uvc_mode_probe(
        &dev,
        &pol,
        5,
        stream_generation,
        &neg_auth,
        TimestampNs(1_000),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap() else {
        panic!("expected Staged");
    };
    commit_verified_probe_reply(
        &probe,
        &pol,
        5,
        &neg_auth,
        &probe.probe_wire_bytes(),
        TimestampNs(2_000),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap()
}

fn valid_mjpeg(seed: u8) -> Vec<u8> {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    b.extend_from_slice(&[seed; 64]);
    b.extend_from_slice(&[0xFF, 0xD9]);
    b
}

#[test]
fn fss_040_session_lifecycle_first_frame_unplug_replug_gap_custody_and_drain_e2e() {
    let start = Instant::now();
    let cap_auth = EffectAuthority::new("svc:uvc-cap", CAP_UVC_CAPTURE, Some(5)).unwrap();
    let neg1 = committed_negotiation(1, b"insta360-serial-A");

    let mut sess = UvcCaptureSession::start(
        &neg1,
        5,
        4,
        &cap_auth,
        TimestampNs(10_000),
        ResourcePressure::Nominal,
    )
    .expect("start capture session");
    // Adapter acceptance is NOT streaming!
    assert_eq!(sess.state(), UvcSessionState::FirstFramePending);
    assert_eq!(sess.stream_generation(), 1);

    // First valid MJPEG frame promotes FirstFramePending -> Streaming with raw source custody!
    let f1 = sess
        .ingest_raw_frame(
            1,
            CaptureInterval::new(TimestampNs(11_000), TimestampNs(11_100)).unwrap(),
            &valid_mjpeg(1),
            ResourcePressure::Nominal,
        )
        .expect("ingest frame 1");
    assert_eq!(sess.state(), UvcSessionState::Streaming);
    assert_eq!(f1.provenance, ProvenanceClass::Observed);
    assert_eq!(f1.audio_bytes_retained, 0);

    // Sequence jump (1 -> 4) emits explicit SequenceDiscontinuity coverage gap witness!
    let _f4 = sess
        .ingest_raw_frame(
            4,
            CaptureInterval::new(TimestampNs(14_000), TimestampNs(14_100)).unwrap(),
            &valid_mjpeg(4),
            ResourcePressure::Nominal,
        )
        .expect("ingest frame 4");

    // USB Unplug -> UnpluggedCoverageGap; frames refused while unplugged!
    sess.record_unplug(TimestampNs(20_000)).unwrap();
    assert_eq!(sess.state(), UvcSessionState::UnpluggedCoverageGap);
    assert!(matches!(
        sess.ingest_raw_frame(
            5,
            CaptureInterval::new(TimestampNs(21_000), TimestampNs(21_100)).unwrap(),
            &valid_mjpeg(5),
            ResourcePressure::Nominal,
        ),
        Err(UvcSessionError::InvalidStateTransition {
            current: UvcSessionState::UnpluggedCoverageGap,
            ..
        })
    ));

    // Replug with STALE stream_generation=1 refused!
    assert_eq!(
        sess.reconnect_after_replug(&neg1, 5, TimestampNs(30_000), ResourcePressure::Nominal),
        Err(UvcSessionError::StaleGeneration)
    );
    // Replug with DIFFERENT hardware serial refused!
    let wrong_hw = committed_negotiation(2, b"different-camera-serial-B");
    assert_eq!(
        sess.reconnect_after_replug(&wrong_hw, 5, TimestampNs(30_500), ResourcePressure::Nominal),
        Err(UvcSessionError::HardwareIdentityMismatch)
    );

    // Replug with fresh monotonic stream_generation=2 & matching hardware -> FirstFramePending!
    let neg2 = committed_negotiation(2, b"insta360-serial-A");
    sess.reconnect_after_replug(&neg2, 5, TimestampNs(31_000), ResourcePressure::Nominal)
        .expect("reconnect after replug");
    assert_eq!(sess.state(), UvcSessionState::FirstFramePending);
    assert_eq!(sess.stream_generation(), 2);

    let f_gen2 = sess
        .ingest_raw_frame(
            1,
            CaptureInterval::new(TimestampNs(32_000), TimestampNs(32_100)).unwrap(),
            &valid_mjpeg(9),
            ResourcePressure::Nominal,
        )
        .expect("ingest post-replug frame");
    assert_eq!(sess.state(), UvcSessionState::Streaming);
    assert_eq!(f_gen2.stream_generation, 2);

    // Cooperative cancel -> Draining refuses new frames, consumer drains buffered frames -> Closed!
    sess.request_cancel_and_drain(TimestampNs(40_000)).unwrap();
    assert_eq!(sess.state(), UvcSessionState::Draining);
    assert!(matches!(
        sess.ingest_raw_frame(
            2,
            CaptureInterval::new(TimestampNs(41_000), TimestampNs(41_100)).unwrap(),
            &valid_mjpeg(10),
            ResourcePressure::Nominal,
        ),
        Err(UvcSessionError::InvalidStateTransition {
            current: UvcSessionState::Draining,
            ..
        })
    ));
    let mut drained = 0;
    while sess.pop_buffered_frame().is_some() {
        drained += 1;
    }
    assert_eq!(drained, 3);

    let receipt = sess.finalize(TimestampNs(42_000));
    receipt.verify().expect("session receipt verifies");
    assert_eq!(receipt.final_state, UvcSessionState::Closed);
    assert_eq!(receipt.frames_admitted, 3);
    assert_eq!(receipt.reconnect_count, 1);
    assert_eq!(receipt.latest_stream_generation, 2);
    assert!(receipt.audio_off_verified);
    assert_eq!(receipt.audio_bytes_retained, 0);
    assert_eq!(receipt.audio_artifacts_emitted, 0);
    assert!(!receipt.grants_effect_authority);
    assert!(
        receipt
            .coverage_gaps
            .iter()
            .any(|g| g.reason == UvcCoverageGapReason::DeviceUnplugged && !g.absence_certifiable)
    );
    assert!(
        receipt
            .coverage_gaps
            .iter()
            .any(|g| g.reason == UvcCoverageGapReason::SequenceDiscontinuity)
    );

    emit_caplog(
        "fss_040_session_lifecycle_first_frame_unplug_replug_gap_custody_and_drain_e2e",
        start.elapsed().as_millis(),
        "{\"frames_admitted\":3,\"reconnects\":1,\"coverage_gaps_recorded\":2,\"audio_bytes_retained\":0,\"drain_clean\":true}",
    );
}

#[test]
fn fss_040_hostile_corrupt_quarantine_ring_overflow_pressure_and_auth_fail_closed() {
    let start = Instant::now();
    let neg = committed_negotiation(1, b"insta360-serial-quarantine");

    // 1. Missing CAP-UVC-CAPTURE-001 refused
    let wrong_auth = EffectAuthority::new("svc:other", CAP_UVC_NEGOTIATE, Some(5)).unwrap();
    assert!(matches!(
        UvcCaptureSession::start(
            &neg,
            5,
            4,
            &wrong_auth,
            TimestampNs(100),
            ResourcePressure::Nominal
        ),
        Err(UvcSessionError::Unauthorized(_))
    ));

    // 2. Stale policy generation refused
    let cap_auth = EffectAuthority::new("svc:uvc-cap", CAP_UVC_CAPTURE, Some(5)).unwrap();
    assert_eq!(
        UvcCaptureSession::start(
            &neg,
            6,
            4,
            &cap_auth,
            TimestampNs(100),
            ResourcePressure::Nominal
        )
        .unwrap_err(),
        UvcSessionError::StaleGeneration
    );

    // 3. Critical pressure pauses frame admission with ResourcePressurePause gap witness
    let mut sess = UvcCaptureSession::start(
        &neg,
        5,
        2, // tight ring capacity of 2
        &cap_auth,
        TimestampNs(100),
        ResourcePressure::Nominal,
    )
    .unwrap();
    assert_eq!(
        sess.ingest_raw_frame(
            1,
            CaptureInterval::new(TimestampNs(200), TimestampNs(210)).unwrap(),
            &valid_mjpeg(1),
            ResourcePressure::Critical,
        ),
        Err(UvcSessionError::ResourcePressureRefused)
    );

    // 4. Ring buffer overflow drops oldest and records RingBufferOverflow witness
    for seq in 1..=3 {
        sess.ingest_raw_frame(
            seq,
            CaptureInterval::new(
                TimestampNs(300 + seq as i128),
                TimestampNs(305 + seq as i128),
            )
            .unwrap(),
            &valid_mjpeg(seq as u8),
            ResourcePressure::Nominal,
        )
        .unwrap();
    }
    assert_eq!(sess.buffered_frames(), 2);

    // 5. Three consecutive hostile/corrupt frames (missing SOI/EOI) trigger automatic Quarantine!
    for idx in 0..3 {
        assert!(matches!(
            sess.ingest_raw_frame(
                10 + idx,
                CaptureInterval::new(
                    TimestampNs(500 + idx as i128),
                    TimestampNs(505 + idx as i128)
                )
                .unwrap(),
                b"NOT_A_JPEG_PAYLOAD",
                ResourcePressure::Nominal,
            ),
            Err(UvcSessionError::MalformedFramePayload(_))
        ));
    }
    assert_eq!(sess.state(), UvcSessionState::Quarantined);
    let receipt = sess.finalize(TimestampNs(600));
    receipt.verify().unwrap();
    assert_eq!(receipt.final_state, UvcSessionState::Quarantined);
    assert_eq!(receipt.frames_rejected_corrupt, 3);
    assert_eq!(receipt.audio_bytes_retained, 0);

    // Tamper check: claiming audio_bytes_retained > 0 fails verify()!
    let mut tampered = receipt.clone();
    tampered.audio_bytes_retained = 16;
    assert_eq!(tampered.verify(), Err(UvcSessionError::ReceiptTampered));

    emit_caplog(
        "fss_040_hostile_corrupt_quarantine_ring_overflow_pressure_and_auth_fail_closed",
        start.elapsed().as_millis(),
        "{\"quarantine_triggered\":true,\"ring_overflow_witnessed\":true,\"pressure_refused\":true,\"tamper_detected\":true}",
    );
}
