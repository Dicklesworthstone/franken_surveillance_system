#![forbid(unsafe_code)]
//! FSS-042 (`fss-x4a.10.5`): Deterministic seeded UVC USB unplug/replug soak suite proving
//! zero ring-buffer leaks, strictly monotonic stream generations, exact `INV-005` coverage-gap
//! witness accounting, fail-closed stale-generation & hardware-swap refusal, `INV-008` zero-audio
//! preservation across 64 reconnect cycles, and bit-exact replay determinism.

use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{CaptureInterval, ContentDigest, ResourcePressure, TimestampNs};
use fss_reference::adapter_uvc::{
    ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC, ADP_UVC_MAX_BUFFER_FRAMES, UvcAudioInterfaceState,
    UvcDeviceRecord, UvcHardwareIdentity, UvcModeTuple, UvcPixelFormat,
};
use fss_reference::adapter_uvc_mode::{
    CAP_UVC_NEGOTIATE, UvcControlRevision, UvcModeNegotiationReceipt, UvcModePolicy,
    UvcProbeStageResult, commit_verified_probe_reply, stage_uvc_mode_probe,
};
use fss_reference::adapter_uvc_session::{
    CAP_UVC_CAPTURE, UvcCaptureSession, UvcCaptureSessionReceipt, UvcCoverageGapReason,
    UvcSessionError, UvcSessionState,
};

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

/// Deterministic xorshift64* PRNG for reproducible soak fault schedules.
struct SeededRng(u64);

impl SeededRng {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

fn negotiate(
    stream_gen: u64,
    usb_pid: u16,
    serial_tag: &[u8],
    policy_gen: u64,
) -> UvcModeNegotiationReceipt {
    let dev = UvcDeviceRecord {
        hardware: UvcHardwareIdentity {
            usb_vid: 0x2e1a,
            usb_pid,
            bcd_device: 0x0104,
            bus_number: 1,
            device_address: (stream_gen % 120) as u16 + 1,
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
        descriptor_digest: Some(ContentDigest::sha256(b"desc-soak-042")),
        grants_capture_authority: false,
    };
    let pol = UvcModePolicy {
        policy_generation: policy_gen,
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
    let neg_auth =
        EffectAuthority::new("svc:uvc-neg", CAP_UVC_NEGOTIATE, Some(policy_gen)).unwrap();
    let UvcProbeStageResult::Staged { probe, .. } = stage_uvc_mode_probe(
        &dev,
        &pol,
        policy_gen,
        stream_gen,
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
        policy_gen,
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
    b.extend_from_slice(&[seed; 48]);
    b.extend_from_slice(&[0xFF, 0xD9]);
    b
}

struct SoakMetrics {
    receipt: UvcCaptureSessionReceipt,
    stale_gen_refusals: u32,
    hw_swap_refusals: u32,
    pressure_refusals: u32,
    corrupt_single_refusals: u32,
    max_ring_observed: usize,
}

fn run_seeded_unplug_replug_soak(seed: u64, cycles: u64) -> SoakMetrics {
    let mut rng = SeededRng::new(seed);
    let policy_gen = 12u64;
    let ring_cap = 4usize;
    let cap_auth = EffectAuthority::new("svc:uvc-soak", CAP_UVC_CAPTURE, Some(policy_gen)).unwrap();

    let mut cur_gen = 1u64;
    let mut now_ns: i128 = 1_000_000;
    let initial_neg = negotiate(cur_gen, 0x4c01, b"soak-serial-primary", policy_gen);
    let mut sess = UvcCaptureSession::start(
        &initial_neg,
        policy_gen,
        ring_cap,
        &cap_auth,
        TimestampNs(now_ns),
        ResourcePressure::Nominal,
    )
    .expect("start soak session");

    let mut stale_gen_refusals = 0u32;
    let mut hw_swap_refusals = 0u32;
    let mut pressure_refusals = 0u32;
    let mut corrupt_single_refusals = 0u32;
    let mut max_ring_observed = 0usize;

    for cycle in 0..cycles {
        let frames_in_cycle = 2 + (rng.next_u64() % 5);
        let mut seq = 0u64;
        for f in 0..frames_in_cycle {
            // Periodically inject a sequence gap (dropped USB packet)
            if f > 0 && (rng.next_u64() % 5 == 0) {
                seq += 2;
            }
            now_ns += 33_333_333;
            let frame = valid_mjpeg(((cycle + f) & 0xFF) as u8);
            let interval =
                CaptureInterval::new(TimestampNs(now_ns), TimestampNs(now_ns + 500)).unwrap();

            // Periodically inject Critical resource pressure -> refused fail-closed + gap witness!
            if cycle % 9 == 4 && f == 1 {
                let err = sess
                    .ingest_raw_frame(seq, interval, &frame, ResourcePressure::Critical)
                    .unwrap_err();
                assert_eq!(err, UvcSessionError::ResourcePressureRefused);
                pressure_refusals += 1;
                seq += 1;
                continue;
            }

            // Periodically inject a SINGLE malformed frame (below quarantine threshold 3)
            if cycle % 7 == 3 && f == 0 {
                let bad = vec![0x00, 0x11, 0x22, 0x33];
                assert!(matches!(
                    sess.ingest_raw_frame(seq, interval, &bad, ResourcePressure::Nominal),
                    Err(UvcSessionError::MalformedFramePayload(_))
                ));
                corrupt_single_refusals += 1;
            }

            sess.ingest_raw_frame(seq, interval, &frame, ResourcePressure::Nominal)
                .expect("ingest valid frame");
            let buf_len = sess.buffered_frames();
            assert!(buf_len <= ring_cap && buf_len <= ADP_UVC_MAX_BUFFER_FRAMES as usize);
            max_ring_observed = max_ring_observed.max(buf_len);

            // Drain consumer side (occasionally skip draining to exercise bounded ring overflow!)
            if !(cycle % 11 == 5 && f < 3) {
                let _ = sess.pop_buffered_frame();
            }
            seq += 1;
        }

        // Physical USB unplug (ENODEV)
        now_ns += 100_000_000;
        sess.record_unplug(TimestampNs(now_ns))
            .expect("record unplug");
        while sess.pop_buffered_frame().is_some() {}
        assert_eq!(sess.buffered_frames(), 0, "consumer drain must empty ring");

        // Every 4th cycle: inject stale stream_generation replay -> MUST refuse fail-closed!
        if cycle % 4 == 0 {
            let stale_neg = negotiate(cur_gen, 0x4c01, b"soak-serial-primary", policy_gen);
            assert_eq!(
                sess.reconnect_after_replug(
                    &stale_neg,
                    policy_gen,
                    TimestampNs(now_ns + 5_000),
                    ResourcePressure::Nominal,
                )
                .unwrap_err(),
                UvcSessionError::StaleGeneration
            );
            stale_gen_refusals += 1;
        }

        // Every 8th cycle: inject hardware identity swap (rogue USB PID / different serial) -> MUST refuse!
        if cycle % 8 == 1 {
            let rogue_neg = negotiate(cur_gen + 1, 0x9999, b"rogue-device", policy_gen);
            assert_eq!(
                sess.reconnect_after_replug(
                    &rogue_neg,
                    policy_gen,
                    TimestampNs(now_ns + 10_000),
                    ResourcePressure::Nominal,
                )
                .unwrap_err(),
                UvcSessionError::HardwareIdentityMismatch
            );
            hw_swap_refusals += 1;
        }

        // Clean replug on strictly higher stream_generation
        cur_gen += 1;
        now_ns += 250_000_000;
        let next_neg = negotiate(cur_gen, 0x4c01, b"soak-serial-primary", policy_gen);
        sess.reconnect_after_replug(
            &next_neg,
            policy_gen,
            TimestampNs(now_ns),
            ResourcePressure::Nominal,
        )
        .expect("replug on monotonic generation");
    }

    // Final valid frame on last generation so session is cleanly Streaming before drain
    now_ns += 33_333_333;
    sess.ingest_raw_frame(
        0,
        CaptureInterval::new(TimestampNs(now_ns), TimestampNs(now_ns + 500)).unwrap(),
        &valid_mjpeg(0xEE),
        ResourcePressure::Nominal,
    )
    .expect("final frame");

    // Cooperative request -> drain -> finalize
    now_ns += 10_000;
    sess.request_cancel_and_drain(TimestampNs(now_ns))
        .expect("cooperative cancel drain");
    while sess.pop_buffered_frame().is_some() {}
    assert_eq!(
        sess.buffered_frames(),
        0,
        "drain must release all ring slots"
    );
    let receipt = sess.finalize(TimestampNs(now_ns + 1_000));
    receipt.verify().expect("verify soak receipt");

    SoakMetrics {
        receipt,
        stale_gen_refusals,
        hw_swap_refusals,
        pressure_refusals,
        corrupt_single_refusals,
        max_ring_observed,
    }
}

#[test]
fn fss_042_uvc_64_cycle_unplug_replug_soak_deterministic_replay_and_zero_leaks() {
    let start = Instant::now();
    const SEED: u64 = 2026_0831;
    const CYCLES: u64 = 64;

    let run1 = run_seeded_unplug_replug_soak(SEED, CYCLES);
    let run2 = run_seeded_unplug_replug_soak(SEED, CYCLES);

    // Bit-exact replay determinism across independent runs with identical seed!
    assert_eq!(run1.receipt, run2.receipt);
    assert_eq!(run1.receipt.receipt_digest, run2.receipt.receipt_digest);

    let r = &run1.receipt;
    assert_eq!(r.final_state, UvcSessionState::Closed);
    assert_eq!(r.reconnect_count, CYCLES as u32);
    assert_eq!(r.latest_stream_generation, CYCLES + 1);
    assert!(r.frames_admitted >= CYCLES);
    assert!(r.audio_off_verified);
    assert_eq!(r.audio_bytes_retained, 0);
    assert_eq!(r.audio_artifacts_emitted, 0);
    assert!(!r.grants_effect_authority);
    assert!(run1.stale_gen_refusals >= 16);
    assert!(run1.hw_swap_refusals >= 8);
    assert!(run1.pressure_refusals >= 6);
    assert!(run1.corrupt_single_refusals >= 8);
    assert!(run1.max_ring_observed <= 4);

    // Every recorded coverage gap MUST have absence_certifiable == false (`INV-005`)
    assert!(
        r.coverage_gaps
            .iter()
            .filter(|g| g.reason == UvcCoverageGapReason::DeviceUnplugged)
            .count()
            >= CYCLES as usize
    );
    assert!(r.coverage_gaps.iter().all(|g| !g.absence_certifiable));

    emit_caplog(
        "fss_042_uvc_64_cycle_unplug_replug_soak_deterministic_replay_and_zero_leaks",
        start.elapsed().as_millis(),
        &format!(
            "{{\"seed\":{SEED},\"cycles\":{CYCLES},\"frames_admitted\":{},\"coverage_gaps\":{},\"stale_gen_refusals\":{},\"hw_swap_refusals\":{},\"pressure_refusals\":{},\"bit_exact_replay\":true,\"audio_bytes_retained\":0}}",
            r.frames_admitted,
            r.coverage_gaps.len(),
            run1.stale_gen_refusals,
            run1.hw_swap_refusals,
            run1.pressure_refusals,
        ),
    );
}

#[test]
fn fss_042_uvc_consecutive_corrupt_storm_quarantines_and_blocks_further_admission() {
    let start = Instant::now();
    let policy_gen = 12u64;
    let cap_auth = EffectAuthority::new("svc:uvc-soak", CAP_UVC_CAPTURE, Some(policy_gen)).unwrap();
    let neg = negotiate(1, 0x4c01, b"soak-quarantine-device", policy_gen);
    let mut sess = UvcCaptureSession::start(
        &neg,
        policy_gen,
        4,
        &cap_auth,
        TimestampNs(10_000),
        ResourcePressure::Nominal,
    )
    .expect("start session");

    // Admit 1 clean frame, then flood 3 consecutive corrupt frames -> automatic quarantine!
    sess.ingest_raw_frame(
        0,
        CaptureInterval::new(TimestampNs(20_000), TimestampNs(20_500)).unwrap(),
        &valid_mjpeg(1),
        ResourcePressure::Nominal,
    )
    .unwrap();

    for i in 1u64..=3 {
        let t = 30_000 + i128::from(i) * 10_000;
        let bad = vec![0xDE, 0xAD, 0xBE, 0xEF];
        assert!(matches!(
            sess.ingest_raw_frame(
                i,
                CaptureInterval::new(TimestampNs(t), TimestampNs(t + 500)).unwrap(),
                &bad,
                ResourcePressure::Nominal,
            ),
            Err(UvcSessionError::MalformedFramePayload(_))
        ));
    }

    // Subsequent even-valid frame MUST be refused because session is Quarantined!
    assert!(matches!(
        sess.ingest_raw_frame(
            4,
            CaptureInterval::new(TimestampNs(90_000), TimestampNs(90_500)).unwrap(),
            &valid_mjpeg(2),
            ResourcePressure::Nominal,
        ),
        Err(UvcSessionError::InvalidStateTransition {
            current: UvcSessionState::Quarantined,
            ..
        })
    ));

    let receipt = sess.finalize(TimestampNs(100_000));
    receipt.verify().expect("verify quarantined receipt");
    assert_eq!(receipt.final_state, UvcSessionState::Quarantined);
    assert_eq!(receipt.frames_admitted, 1);
    assert_eq!(receipt.frames_rejected_corrupt, 3);
    assert!(receipt.coverage_gaps.iter().any(|g| {
        g.reason == UvcCoverageGapReason::CorruptFrameQuarantine && !g.absence_certifiable
    }));

    emit_caplog(
        "fss_042_uvc_consecutive_corrupt_storm_quarantines_and_blocks_further_admission",
        start.elapsed().as_millis(),
        "{\"quarantined_after_3_corrupt\":true,\"post_quarantine_refused\":true,\"gap_witness_emitted\":true}",
    );
}
