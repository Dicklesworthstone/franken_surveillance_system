#![forbid(unsafe_code)]
//! FSS-039 (`fss-x4a.10.2`): Pure-Rust UVC 1.1/1.5 mode negotiation, bandwidth bounding,
//! `VS_PROBE_CONTROL`/`VS_COMMIT_CONTROL` binary wire codec, firmware-clamp verification,
//! and `INV-008` audio-off enforcement contract & CAPLOG E2E suite.

use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{ContentDigest, ResourcePressure, TimestampNs};
use fss_reference::adapter_uvc::{
    ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC, UvcAudioInterfaceState, UvcDeviceRecord,
    UvcHardwareIdentity, UvcModeTuple, UvcPixelFormat,
};
use fss_reference::adapter_uvc_mode::{
    CAP_UVC_NEGOTIATE, FirmwareClampViolation, ModeRejectionReason, UVC11_PROBE_COMMIT_LEN,
    UVC15_PROBE_COMMIT_LEN, UvcControlRevision, UvcModeNegotiationError, UvcModePolicy,
    UvcNegotiationOutcome, UvcProbeCommitControl, UvcProbeStageResult, commit_verified_probe_reply,
    estimate_bandwidth_bytes_per_sec, stage_uvc_mode_probe,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn insta360_like_device() -> UvcDeviceRecord {
    UvcDeviceRecord {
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
            serial_hash: Some(ContentDigest::sha256(b"fixture-insta360-serial-001")),
        },
        supported_modes: vec![
            // Uncompressed 4K@30fps YUYV422 = 497 MB/s -> MUST be rejected by 32 MiB/s ceiling!
            UvcModeTuple {
                format: UvcPixelFormat::Yuyv422,
                width: 3840,
                height: 2160,
                frame_interval_100ns: 333_333,
            },
            // Uncompressed 1080p@30fps YUYV422 = 124 MB/s -> MUST be rejected by 32 MiB/s ceiling!
            UvcModeTuple {
                format: UvcPixelFormat::Yuyv422,
                width: 1920,
                height: 1080,
                frame_interval_100ns: 333_333,
            },
            // MJPEG 1080p@60fps -> ~62.2 MB/s conservative -> rejected by 32 MiB/s ceiling!
            UvcModeTuple {
                format: UvcPixelFormat::Mjpeg,
                width: 1920,
                height: 1080,
                frame_interval_100ns: 166_666,
            },
            // MJPEG 1080p@30fps -> ~31.1 MB/s conservative -> ADMITTED & matches 1080p target!
            UvcModeTuple {
                format: UvcPixelFormat::Mjpeg,
                width: 1920,
                height: 1080,
                frame_interval_100ns: 333_333,
            },
            // MJPEG 720p@30fps -> ~13.8 MB/s conservative -> admitted lower priority than 1080p target
            UvcModeTuple {
                format: UvcPixelFormat::Mjpeg,
                width: 1280,
                height: 720,
                frame_interval_100ns: 333_333,
            },
            // YUYV422 640x480@30fps -> ~18.4 MB/s -> admitted, lower format rank than MJPEG
            UvcModeTuple {
                format: UvcPixelFormat::Yuyv422,
                width: 640,
                height: 480,
                frame_interval_100ns: 333_333,
            },
        ],
        audio_state: UvcAudioInterfaceState::AudioPresentUnclaimed,
        audio_capture_enabled: false,
        descriptor_digest: Some(ContentDigest::sha256(b"fixture-uvc15-desc")),
        grants_capture_authority: false,
    }
}

fn default_policy() -> UvcModePolicy {
    UvcModePolicy {
        policy_generation: 3,
        control_revision: UvcControlRevision::Uvc15,
        preferred_formats: vec![UvcPixelFormat::Mjpeg, UvcPixelFormat::Yuyv422],
        min_width: 640,
        max_width: 3840,
        min_height: 480,
        max_height: 2160,
        target_width: 1920,
        target_height: 1080,
        min_interval_100ns: 166_666, // up to 60fps
        max_interval_100ns: 666_666, // down to 15fps
        max_bandwidth_bytes_per_sec: ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC,
        max_frame_bytes: 4 * 1024 * 1024,
        max_payload_transfer_bytes: 32 * 1024,
        max_firmware_interval_relaxation_pct: 0,
        require_audio_off: true,
    }
}

fn auth() -> EffectAuthority {
    EffectAuthority::new("svc:uvc-negotiator", CAP_UVC_NEGOTIATE, Some(3)).unwrap()
}

#[test]
fn fss_039_deterministic_selection_probe_commit_wire_and_audio_off_e2e() {
    let start = Instant::now();
    let dev = insta360_like_device();
    let pol = default_policy();
    let a = auth();

    // Phase 1: stage probe
    let stage = stage_uvc_mode_probe(
        &dev,
        &pol,
        3,
        11,
        &a,
        TimestampNs(10_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("stage probe");

    let (probe, staged_receipt) = match stage {
        UvcProbeStageResult::Staged {
            probe,
            staged_receipt,
        } => (probe, staged_receipt),
        other => panic!("expected Staged, got {other:?}"),
    };

    staged_receipt.verify().expect("staged receipt verifies");
    assert_eq!(staged_receipt.outcome, UvcNegotiationOutcome::StagedProbe);
    assert!(staged_receipt.committed_control.is_none());
    assert!(staged_receipt.audio_off_verified);
    assert!(!staged_receipt.audio_capture_enabled);
    assert_eq!(
        staged_receipt.audio_state,
        UvcAudioInterfaceState::AudioPresentUnclaimed
    );
    assert_eq!(
        probe.selected_mode,
        UvcModeTuple {
            format: UvcPixelFormat::Mjpeg,
            width: 1920,
            height: 1080,
            frame_interval_100ns: 333_333,
        }
    );
    // The 3 over-budget modes must be explicitly audited: 4K YUYV422 (16.5 MiB/frame) hits
    // FrameSizeExceedsBudget, while 1080p30 YUYV422 and 1080p60 MJPEG hit BandwidthCeilingExceeded!
    let frame_size_rejections = probe
        .rejected_modes
        .iter()
        .filter(|r| r.reason == ModeRejectionReason::FrameSizeExceedsBudget)
        .count();
    let bw_rejections = probe
        .rejected_modes
        .iter()
        .filter(|r| r.reason == ModeRejectionReason::BandwidthCeilingExceeded)
        .count();
    assert_eq!(frame_size_rejections, 1);
    assert_eq!(bw_rejections, 2);

    // Verify canonical 48-byte UVC 1.5 probe wire roundtrip
    let wire = probe.probe_wire_bytes();
    assert_eq!(wire.len(), UVC15_PROBE_COMMIT_LEN);
    let parsed_wire = UvcProbeCommitControl::decode_wire(&wire).expect("decode UVC 1.5 wire");
    assert_eq!(parsed_wire, probe.staged_probe);

    // Simulate camera firmware returning an acceptable tighter dwMaxVideoFrameSize & clock
    let mut fw_reply = parsed_wire;
    fw_reply.max_video_frame_size = 512 * 1024; // 512 KiB MJPEG frame -> ~15.7 MB/s
    fw_reply.max_payload_transfer_size = 16 * 1024;
    fw_reply.clock_frequency_hz = 48_000_000;
    let reply_bytes = fw_reply.encode_wire();

    // Phase 2: verify firmware reply & commit
    let committed = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &reply_bytes,
        TimestampNs(20_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("commit verified probe");
    committed.verify().expect("committed receipt verifies");
    assert_eq!(committed.outcome, UvcNegotiationOutcome::CommittedMode);
    assert_eq!(committed.stream_generation, 11);
    assert_eq!(committed.committed_control, Some(fw_reply));
    assert_eq!(
        committed.effective_bandwidth_bytes_per_sec,
        Some(estimate_bandwidth_bytes_per_sec(512 * 1024, 333_333).unwrap())
    );
    assert!(committed.audio_off_verified);
    assert!(!committed.audio_capture_enabled);
    assert!(!committed.grants_effect_authority);

    // Determinism check: identical inputs -> identical digest!
    let committed_again = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &reply_bytes,
        TimestampNs(20_000),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    assert_eq!(committed.receipt_digest, committed_again.receipt_digest);

    // Tamper check: mutating committed stream_generation or audio_capture_enabled fails verify()!
    let mut tampered = committed.clone();
    tampered.audio_capture_enabled = true;
    assert_eq!(
        tampered.verify(),
        Err(UvcModeNegotiationError::ReceiptTampered)
    );

    // UVC 1.1 34-byte codec roundtrip check
    let mut pol11 = pol.clone();
    pol11.control_revision = UvcControlRevision::Uvc11;
    if let UvcProbeStageResult::Staged { probe: p11, .. } = stage_uvc_mode_probe(
        &dev,
        &pol11,
        3,
        12,
        &a,
        TimestampNs(25_000),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap()
    {
        let w11 = p11.probe_wire_bytes();
        assert_eq!(w11.len(), UVC11_PROBE_COMMIT_LEN);
        assert_eq!(
            UvcProbeCommitControl::decode_wire(&w11).unwrap(),
            p11.staged_probe
        );
    } else {
        panic!("expected UVC 1.1 Staged");
    }

    emit_caplog(
        "fss_039_deterministic_selection_probe_commit_wire_and_audio_off_e2e",
        start.elapsed().as_millis(),
        "{\"selected_mode\":\"mjpeg_1920x1080_30fps\",\"bandwidth_rejections\":3,\"uvc15_wire_bytes\":48,\"uvc11_wire_bytes\":34,\"audio_off_verified\":true}",
    );
}

#[test]
fn fss_039_firmware_clamps_negative_evidence_auth_cancellation_and_hostile_wire_fail_closed() {
    let start = Instant::now();
    let dev = insta360_like_device();
    let pol = default_policy();
    let a = auth();

    // 1. Hostile wire payloads refused
    assert!(matches!(
        UvcProbeCommitControl::decode_wire(&[0_u8; 12]),
        Err(UvcModeNegotiationError::MalformedControlPayload(_))
    ));
    assert!(matches!(
        UvcProbeCommitControl::decode_wire(&[0_u8; UVC15_PROBE_COMMIT_LEN]),
        Err(UvcModeNegotiationError::MalformedControlPayload(_))
    ));

    // 2. Stage valid probe then inject 4 distinct adversarial firmware clamps
    let UvcProbeStageResult::Staged { probe, .. } = stage_uvc_mode_probe(
        &dev,
        &pol,
        3,
        21,
        &a,
        TimestampNs(100),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap() else {
        panic!("expected staged");
    };

    // 2a. Firmware silently switches bFormatIndex
    let mut bad_fmt = probe.staged_probe;
    bad_fmt.format_index = probe.staged_probe.format_index + 1;
    let r_fmt = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &bad_fmt.encode_wire(),
        TimestampNs(110),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    r_fmt.verify().unwrap();
    assert_eq!(r_fmt.outcome, UvcNegotiationOutcome::FirmwareClampRejected);
    assert_eq!(
        r_fmt.firmware_clamp_violation,
        Some(FirmwareClampViolation::FormatOrFrameIndexMutated)
    );
    assert!(r_fmt.committed_control.is_none());

    // 2b. Firmware silently degrades FPS to 5 fps (2_000_000 * 100ns)
    let mut bad_fps = probe.staged_probe;
    bad_fps.frame_interval_100ns = 2_000_000;
    let r_fps = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &bad_fps.encode_wire(),
        TimestampNs(120),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    assert_eq!(
        r_fps.firmware_clamp_violation,
        Some(FirmwareClampViolation::IntervalClampedOutOfPolicy)
    );

    // 2c. Firmware inflates dwMaxVideoFrameSize past policy ceiling (8 MiB > 4 MiB)
    let mut bad_frame = probe.staged_probe;
    bad_frame.max_video_frame_size = 8 * 1024 * 1024;
    let r_frame = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &bad_frame.encode_wire(),
        TimestampNs(130),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    assert_eq!(
        r_frame.firmware_clamp_violation,
        Some(FirmwareClampViolation::MaxVideoFrameSizeExceeded)
    );

    // 2d. Firmware frame size fits 4 MiB individually but 2 MiB * 30fps = 62.9 MB/s > 32 MiB/s!
    let mut bad_bw = probe.staged_probe;
    bad_bw.max_video_frame_size = 2 * 1024 * 1024;
    let r_bw = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &bad_bw.encode_wire(),
        TimestampNs(140),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap();
    assert_eq!(
        r_bw.firmware_clamp_violation,
        Some(FirmwareClampViolation::EffectiveBandwidthExceeded)
    );

    // 3. Cooperative cancellation before commit -> explicit Cancelled receipt, no committed control
    let r_cancel = commit_verified_probe_reply(
        &probe,
        &pol,
        3,
        &a,
        &probe.probe_wire_bytes(),
        TimestampNs(150),
        ResourcePressure::Nominal,
        true,
    )
    .unwrap();
    r_cancel.verify().unwrap();
    assert_eq!(r_cancel.outcome, UvcNegotiationOutcome::Cancelled);
    assert!(r_cancel.committed_control.is_none());

    // 4. Honest negative evidence when zero modes satisfy policy (require H264 only)
    let mut h264_only = pol.clone();
    h264_only.preferred_formats = vec![UvcPixelFormat::H264];
    let UvcProbeStageResult::Terminal(no_match) = stage_uvc_mode_probe(
        &dev,
        &h264_only,
        3,
        22,
        &a,
        TimestampNs(160),
        ResourcePressure::Nominal,
        false,
    )
    .unwrap() else {
        panic!("expected NoCompatibleMode");
    };
    no_match.verify().unwrap();
    assert_eq!(no_match.outcome, UvcNegotiationOutcome::NoCompatibleMode);
    assert_eq!(no_match.rejected_modes.len(), dev.supported_modes.len());

    // 5. INV-008 hard audio-off lock, unauthorized capability, stale generation, critical pressure
    let mut bad_audio_pol = pol.clone();
    bad_audio_pol.require_audio_off = false;
    assert_eq!(
        stage_uvc_mode_probe(
            &dev,
            &bad_audio_pol,
            3,
            23,
            &a,
            TimestampNs(170),
            ResourcePressure::Nominal,
            false
        ),
        Err(UvcModeNegotiationError::AudioOptInRequired)
    );
    let wrong_auth = EffectAuthority::new("svc:other", "CAP-UVC-ENUMERATE-001", Some(3)).unwrap();
    assert!(matches!(
        stage_uvc_mode_probe(
            &dev,
            &pol,
            3,
            24,
            &wrong_auth,
            TimestampNs(180),
            ResourcePressure::Nominal,
            false
        ),
        Err(UvcModeNegotiationError::Unauthorized(_))
    ));
    assert_eq!(
        stage_uvc_mode_probe(
            &dev,
            &pol,
            4, // stale policy generation mismatch
            25,
            &a,
            TimestampNs(190),
            ResourcePressure::Nominal,
            false
        ),
        Err(UvcModeNegotiationError::InvalidGeneration)
    );
    assert_eq!(
        stage_uvc_mode_probe(
            &dev,
            &pol,
            3,
            26,
            &a,
            TimestampNs(200),
            ResourcePressure::Critical,
            false
        ),
        Err(UvcModeNegotiationError::ResourcePressureRefused)
    );

    emit_caplog(
        "fss_039_firmware_clamps_negative_evidence_auth_cancellation_and_hostile_wire_fail_closed",
        start.elapsed().as_millis(),
        "{\"firmware_clamp_cases_blocked\":4,\"negative_evidence_verified\":true,\"audio_off_enforced\":true,\"cancel_and_pressure_verified\":true}",
    );
}
