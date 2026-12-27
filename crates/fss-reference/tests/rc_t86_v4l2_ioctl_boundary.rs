#![forbid(unsafe_code)]
//! `RC-T86` — Real filesystem refusals and fixture-backed V4L2 traces for `RC-93` (`DEP-V4L2-001`).
//! 1. FIFO masquerade refusal (`ERR-UVC-QUERYCAP-FAILED` / `ENOTTY`, 0 accepted frames) + `INV-008` audio refusal.
//! 2. Format/dimension mismatch quarantine (`ERR-UVC-FORMAT-MISMATCH`, zero silent drift).
//! 3. Deterministic ioctl-trace capture of >= 30 frames verifying exact ordered `VIDIOC_QUERYCAP ->
//!    ENUM_FMT -> S_FMT -> REQBUFS -> STREAMON -> (DQBUF/QBUF)*N -> STREAMOFF`, monotonic->wall
//!    `CaptureInterval` bounds, SHA-256 custody digests, and multi-camera `BufferAccountant` ceiling.
//! 4. Hot-unplug (`ENODEV`) & corrupt frame injection (`NotObservable`, `absence_certifiable == false`).
//! 5. Cooperative `Cx` cancellation mid-poll (`VIDIOC_STREAMOFF`, fd closed, reservation released).
//! 6. Hindsight deterministic replay (`FHV4` binary codec, zero `/dev/video*` access, byte-identical
//!    `CaptureInterval`s and SHA-256 custody digests + tamper detection).
//! 7. 50-consecutive-`EAGAIN` anti-spin burst & partial MJPEG SOS-without-EOI quarantine + recovery.

use std::fs::{self, File};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::{ContentDigest, Generation, KnowledgeState, TimestampNs};
use fss_reference::adapter_uvc_v4l2_kernel::{
    ERR_UVC_FORMAT_MISMATCH, ERR_UVC_MEMORY_BUDGET, ERR_UVC_QUERYCAP_FAILED,
    HindsightReplayTransport, HindsightV4l2Log, LINUX_ERRNO_ENODEV, LINUX_ERRNO_ENOTTY,
    LinuxCharV4l2Transport, V4l2DequeuedFrame, V4l2FixtureStep, V4l2FixtureTransport,
    V4l2FormatRequest, V4l2HealthDelta, V4l2IoctlOp, V4l2NegotiatedFormat, V4l2NegotiatedSession,
    V4l2SessionStep, V4l2TransportError, V4l2ValidatedFrame, fourcc_to_string,
    verify_open_v4l2_char_device,
};
use fss_tensor::buffer_accounting::{
    BufferAccountant, BufferAccountingError, BufferAccountingPolicy,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn never_cancelled() -> bool {
    false
}

fn valid_mjpeg_frame(tag: u8) -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x06, b'F', b'S', b'S', tag, 0xFF, 0xD9,
    ]
}

fn truncated_mjpeg_sos_without_eoi(tag: u8) -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xDA, 0x00, 0x08, b'T', b'R', b'U', b'N', b'C', tag,
    ]
}

fn test_accountant(max_total_bytes: usize) -> Result<BufferAccountant, BufferAccountingError> {
    let policy = BufferAccountingPolicy {
        max_total_bytes,
        max_decoded_frame_bytes: max_total_bytes,
        max_tensor_workspace_bytes: max_total_bytes,
        max_staging_scratch_bytes: max_total_bytes,
        max_live_buffers: 64,
        alignment_bytes: 64,
        elevated_threshold_bps: 7_000,
        critical_threshold_bps: 9_000,
    };
    BufferAccountant::new(policy)
}

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

fn format_jsonl_telemetry(
    scenario: &str,
    ioctl_sequence: &[V4l2IoctlOp],
    negotiated: V4l2NegotiatedFormat,
    frame: &V4l2ValidatedFrame,
    coverage_state: &str,
    exit_reason: &str,
    elapsed_us: u128,
) -> String {
    let ops: Vec<&str> = ioctl_sequence.iter().map(|o| o.as_str()).collect();
    format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"{}\",\"ioctl_sequence\":{:?},\"negotiated_fourcc\":\"{}\",\"dimensions\":\"{}x{}\",\"monotonic_ns\":{},\"wall_bracket_ns\":{},\"coverage_state\":\"{}\",\"exit_reason\":\"{}\",\"elapsed_us\":{}}}",
        now_ns(),
        scenario,
        ops,
        fourcc_to_string(negotiated.fourcc),
        negotiated.width,
        negotiated.height,
        frame.kernel_monotonic_ns,
        frame.clock_skew_bound_ns,
        coverage_state,
        exit_reason,
        elapsed_us
    )
}

#[test]
fn rc_t86_01_fifo_masquerade_and_regular_file_refused_fail_closed() -> TestResult {
    let dir = std::env::temp_dir().join(format!("rc_t86_fifo_{}", std::process::id()));
    fs::create_dir(&dir)?;

    // 1. Regular file carrying valid MJPEG bytes MUST fail verify_open_v4l2_char_device AND LinuxCharV4l2Transport::open.
    let reg_path = dir.join("video99");
    {
        let mut f = File::create(&reg_path)?;
        f.write_all(&valid_mjpeg_frame(1))?;
    }
    let reg_file = File::open(&reg_path)?;
    let reg_err = verify_open_v4l2_char_device(&reg_file, &reg_path)
        .err()
        .ok_or("regular file masquerading as video node must fail")?;
    assert!(matches!(
        reg_err,
        V4l2TransportError::QueryCapFailed {
            errno: LINUX_ERRNO_ENOTTY,
            stable_id: ERR_UVC_QUERYCAP_FAILED,
            ..
        }
    ));
    let open_reg_err = LinuxCharV4l2Transport::open(&reg_path)
        .err()
        .ok_or("live open on regular file must fail closed")?;
    assert_eq!(open_reg_err.stable_id(), ERR_UVC_QUERYCAP_FAILED);

    // 2. Real POSIX FIFO masquerading as a V4L2 camera MUST fail closed with ENOTTY / ERR-UVC-QUERYCAP-FAILED.
    let fifo_path = dir.join("video0_fifo");
    let status = Command::new("mkfifo").arg(&fifo_path).status()?;
    assert!(status.success(), "mkfifo failed with {status}");
    #[cfg(unix)]
    assert!(fs::symlink_metadata(&fifo_path)?.file_type().is_fifo());
    let fifo_err = LinuxCharV4l2Transport::open(&fifo_path)
        .err()
        .ok_or("POSIX FIFO masquerade must fail closed with ENOTTY")?;
    assert!(matches!(
        fifo_err,
        V4l2TransportError::QueryCapFailed {
            errno: LINUX_ERRNO_ENOTTY,
            stable_id: ERR_UVC_QUERYCAP_FAILED,
            ..
        }
    ));

    // 3. Audio endpoint `/dev/snd/pcmC0D0c` MUST be refused fail-closed under INV-008.
    let audio_err = LinuxCharV4l2Transport::open("/dev/snd/pcmC0D0c")
        .err()
        .ok_or("audio endpoint must be refused")?;
    assert_eq!(audio_err.stable_id(), "ERR-UVC-AUDIO-FORBIDDEN");

    fs::remove_dir_all(&dir)?;
    Ok(())
}

#[test]
fn rc_t86_02_format_and_dimension_mismatch_quarantined_without_silent_drift() -> TestResult {
    let mut accountant = test_accountant(16 * 1024 * 1024)?;
    let now = TimestampNs(1_760_000_000_000_000_000);
    let req = V4l2FormatRequest {
        fourcc: *b"MJPG",
        width: 1280,
        height: 720,
        max_frame_bytes: 512 * 1024,
        ring_buffer_count: 4,
    };

    // Case A: kernel silently drifts dimensions 1280x720 -> 640x480.
    let mut dim_drift = V4l2FixtureTransport::new_mjpeg(1280, 720, Vec::new());
    dim_drift.forced_negotiated_format = Some(V4l2NegotiatedFormat {
        fourcc: *b"MJPG",
        width: 640,
        height: 480,
        bytes_per_line: 1280,
        size_image: 307_200,
    });
    let err = V4l2NegotiatedSession::negotiate_and_start(
        dim_drift,
        "cam-front",
        req,
        &mut accountant,
        Generation(1),
        now,
        false,
        &never_cancelled,
    )
    .err()
    .ok_or("dimension drift must fail closed")?;
    assert!(matches!(
        err,
        V4l2TransportError::FormatMismatch {
            stable_id: ERR_UVC_FORMAT_MISMATCH,
            requested_width: 1280,
            negotiated_width: 640,
            ..
        }
    ));
    assert_eq!(accountant.live_buffers(), 0);

    // Case B: kernel silently drifts FourCC MJPG -> YUYV.
    let mut fourcc_drift = V4l2FixtureTransport::new_mjpeg(1280, 720, Vec::new());
    fourcc_drift.forced_negotiated_format = Some(V4l2NegotiatedFormat {
        fourcc: *b"YUYV",
        width: 1280,
        height: 720,
        bytes_per_line: 2560,
        size_image: 1_843_200,
    });
    let err2 = V4l2NegotiatedSession::negotiate_and_start(
        fourcc_drift,
        "cam-front",
        req,
        &mut accountant,
        Generation(1),
        now,
        false,
        &never_cancelled,
    )
    .err()
    .ok_or("FourCC drift must fail closed")?;
    assert_eq!(err2.stable_id(), ERR_UVC_FORMAT_MISMATCH);
    assert_eq!(accountant.live_buffers(), 0);
    Ok(())
}

#[test]
fn rc_t86_03_capture_35_frames_ioctl_sequence_custody_and_buffer_accountant_ceiling() -> TestResult
{
    let t0 = Instant::now();
    let base_wall: i128 = 1_760_000_000_000_000_000;
    let steps: Vec<V4l2FixtureStep> = (1..=35_u32)
        .map(|seq| {
            let mono = i128::from(seq) * 33_333_333;
            let wall_before = base_wall + mono;
            let wall_after = wall_before + 450_000; // 450 us wall bracket
            V4l2FixtureStep::Frame(V4l2DequeuedFrame {
                sequence: seq,
                kernel_monotonic_ns: mono,
                wall_bracket_before_ns: wall_before,
                wall_bracket_after_ns: wall_after,
                payload: valid_mjpeg_frame(seq as u8),
            })
        })
        .collect();

    let transport = V4l2FixtureTransport::new_mjpeg(640, 480, steps);
    let req = V4l2FormatRequest {
        fourcc: *b"MJPG",
        width: 640,
        height: 480,
        max_frame_bytes: 256 * 1024,
        ring_buffer_count: 4, // 4 * 256 KiB = 1 MiB
    };
    let mut accountant = test_accountant(1_500_000)?; // fits 1 camera (1 MiB), rejects 2nd camera!
    let now = TimestampNs(base_wall);

    let mut session = V4l2NegotiatedSession::negotiate_and_start(
        transport,
        "cam-driveway",
        req,
        &mut accountant,
        Generation(1),
        now,
        true,
        &never_cancelled,
    )?;

    // Multi-camera contention test: 2nd camera exceeding BufferAccountant ceiling MUST fail closed.
    let second_transport = V4l2FixtureTransport::new_mjpeg(640, 480, Vec::new());
    let mem_err = V4l2NegotiatedSession::negotiate_and_start(
        second_transport,
        "cam-porch",
        req,
        &mut accountant,
        Generation(1),
        now,
        false,
        &never_cancelled,
    )
    .err()
    .ok_or("2nd camera exceeding BufferAccountant must fail closed")?;
    assert_eq!(mem_err.stable_id(), ERR_UVC_MEMORY_BUDGET);

    let mut last_frame = None;
    for expected_seq in 1..=35_u32 {
        let step = session.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
        match step {
            V4l2SessionStep::Frame(frame) => {
                assert_eq!(frame.sequence, expected_seq);
                assert_eq!(frame.raw_bytes, valid_mjpeg_frame(expected_seq as u8));
                assert_eq!(
                    frame.custody_sha256,
                    ContentDigest::sha256(&frame.raw_bytes)
                );
                assert!(frame.evidence_interval.earliest <= frame.evidence_interval.latest);
                assert_eq!(frame.clock_skew_bound_ns, 450_000);
                last_frame = Some(frame);
            }
            other => return Err(format!("expected frame {expected_seq}, got {other:?}").into()),
        }
    }

    session.stop(&mut accountant, now);
    assert_eq!(accountant.live_buffers(), 0);
    assert!(session.is_fd_closed());

    let trace = session.ioctl_trace();
    assert_eq!(trace.len(), 5 + 35 * 2 + 1);
    assert_eq!(
        &trace[..5],
        &[
            V4l2IoctlOp::QueryCap,
            V4l2IoctlOp::EnumFmt,
            V4l2IoctlOp::SetFmt,
            V4l2IoctlOp::ReqBufs,
            V4l2IoctlOp::StreamOn,
        ]
    );
    assert_eq!(
        &trace[5..trace.len() - 1],
        [V4l2IoctlOp::DqBuf, V4l2IoctlOp::QBuf].repeat(35)
    );
    assert_eq!(trace.last(), Some(&V4l2IoctlOp::StreamOff));

    let jsonl = format_jsonl_telemetry(
        "capture_35_frames",
        trace,
        session.negotiated_format(),
        last_frame.as_ref().ok_or("expected a captured frame")?,
        "covered",
        "completed",
        t0.elapsed().as_micros(),
    );
    assert!(jsonl.contains("\"negotiated_fourcc\":\"MJPG\""));
    assert!(jsonl.contains("\"dimensions\":\"640x480\""));
    assert!(jsonl.contains("VIDIOC_QUERYCAP"));
    assert_eq!(jsonl.matches("VIDIOC_DQBUF").count(), 35);
    assert_eq!(jsonl.matches("VIDIOC_QBUF").count(), 35);
    assert!(jsonl.contains("VIDIOC_STREAMOFF"));
    Ok(())
}

#[test]
fn rc_t86_04_hot_unplug_enodev_and_corrupt_frame_emit_coverage_gap() -> TestResult {
    let base_wall: i128 = 1_760_000_000_000_000_000;
    let steps = vec![
        V4l2FixtureStep::Frame(V4l2DequeuedFrame {
            sequence: 1,
            kernel_monotonic_ns: 33_000_000,
            wall_bracket_before_ns: base_wall,
            wall_bracket_after_ns: base_wall + 100_000,
            payload: valid_mjpeg_frame(1),
        }),
        V4l2FixtureStep::Frame(V4l2DequeuedFrame {
            sequence: 2,
            kernel_monotonic_ns: 66_000_000,
            wall_bracket_before_ns: base_wall + 33_000_000,
            wall_bracket_after_ns: base_wall + 33_100_000,
            payload: truncated_mjpeg_sos_without_eoi(2),
        }),
        V4l2FixtureStep::Unplugged {
            errno: LINUX_ERRNO_ENODEV,
            cause: "enodev",
        },
    ];
    let transport = V4l2FixtureTransport::new_mjpeg(640, 480, steps);
    let req = V4l2FormatRequest {
        fourcc: *b"MJPG",
        width: 640,
        height: 480,
        max_frame_bytes: 256 * 1024,
        ring_buffer_count: 2,
    };
    let mut accountant = test_accountant(8 * 1024 * 1024)?;
    let now = TimestampNs(base_wall);
    let mut session = V4l2NegotiatedSession::negotiate_and_start(
        transport,
        "cam-garage",
        req,
        &mut accountant,
        Generation(1),
        now,
        true,
        &never_cancelled,
    )?;

    assert!(matches!(
        session.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled),
        Ok(V4l2SessionStep::Frame(_))
    ));
    assert!(matches!(
        session.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled),
        Ok(V4l2SessionStep::FrameQuarantined {
            delta: V4l2HealthDelta::FrameTruncated { sequence: 2, .. },
            ..
        })
    ));
    let unplug = session.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
    assert_eq!(
        unplug,
        V4l2SessionStep::CoverageGap {
            knowledge_state: KnowledgeState::NotObservable,
            absence_certifiable: false,
            errno: LINUX_ERRNO_ENODEV,
            cause: "enodev",
            streamoff_invoked: true,
        }
    );
    assert!(session.is_fd_closed());
    assert_eq!(accountant.live_buffers(), 0);
    Ok(())
}

#[test]
fn rc_t86_05_cx_cancellation_mid_poll_invokes_streamoff_and_closes_fd() -> TestResult {
    let steps = vec![V4l2FixtureStep::WouldBlock; 10];
    let transport = V4l2FixtureTransport::new_mjpeg(640, 480, steps);
    let req = V4l2FormatRequest {
        fourcc: *b"MJPG",
        width: 640,
        height: 480,
        max_frame_bytes: 256 * 1024,
        ring_buffer_count: 2,
    };
    let mut accountant = test_accountant(8 * 1024 * 1024)?;
    let now = TimestampNs(1_760_000_000_000_000_000);
    let mut session = V4l2NegotiatedSession::negotiate_and_start(
        transport,
        "cam-entry",
        req,
        &mut accountant,
        Generation(1),
        now,
        false,
        &never_cancelled,
    )?;

    let cancel_flag = AtomicBool::new(true);
    let step = session.poll_next_frame(50, 10, &mut accountant, now, &|| {
        cancel_flag.load(Ordering::Relaxed)
    })?;
    assert_eq!(
        step,
        V4l2SessionStep::Cancelled {
            streamoff_invoked: true,
            fd_closed: true,
        }
    );
    assert!(session.is_fd_closed());
    assert_eq!(session.ioctl_trace().last(), Some(&V4l2IoctlOp::StreamOff));
    assert_eq!(accountant.live_buffers(), 0);
    Ok(())
}

#[test]
fn rc_t86_06_hindsight_log_offline_deterministic_replay_byte_identical() -> TestResult {
    let base_wall: i128 = 1_760_100_000_000_000_000;
    let steps = vec![
        V4l2FixtureStep::Frame(V4l2DequeuedFrame {
            sequence: 1,
            kernel_monotonic_ns: 10_000_000,
            wall_bracket_before_ns: base_wall,
            wall_bracket_after_ns: base_wall + 250_000,
            payload: valid_mjpeg_frame(11),
        }),
        V4l2FixtureStep::Frame(V4l2DequeuedFrame {
            sequence: 2,
            kernel_monotonic_ns: 43_000_000,
            wall_bracket_before_ns: base_wall + 33_000_000,
            wall_bracket_after_ns: base_wall + 33_250_000,
            payload: valid_mjpeg_frame(22),
        }),
        V4l2FixtureStep::Unplugged {
            errno: LINUX_ERRNO_ENODEV,
            cause: "enodev",
        },
    ];
    let req = V4l2FormatRequest {
        fourcc: *b"MJPG",
        width: 640,
        height: 480,
        max_frame_bytes: 256 * 1024,
        ring_buffer_count: 2,
    };
    let mut accountant = test_accountant(8 * 1024 * 1024)?;
    let now = TimestampNs(base_wall);

    // 1. Capture a fixture trace with Hindsight logging enabled.
    let mut live = V4l2NegotiatedSession::negotiate_and_start(
        V4l2FixtureTransport::new_mjpeg(640, 480, steps),
        "cam-hindsight",
        req,
        &mut accountant,
        Generation(1),
        now,
        true,
        &never_cancelled,
    )?;

    let live_s1 = live.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
    let live_s2 = live.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
    let live_gap = live.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
    assert!(matches!(live_s1, V4l2SessionStep::Frame(ref frame) if frame.sequence == 1));
    assert!(matches!(live_s2, V4l2SessionStep::Frame(ref frame) if frame.sequence == 2));
    assert!(matches!(
        live_gap,
        V4l2SessionStep::CoverageGap {
            errno: LINUX_ERRNO_ENODEV,
            absence_certifiable: false,
            ..
        }
    ));

    let encoded = live
        .hindsight_log()
        .ok_or("expected hindsight log")?
        .to_canonical_bytes()?;

    // Tampered Hindsight bytes MUST fail integrity check.
    let mut tampered = encoded.clone();
    *tampered.last_mut().ok_or("empty FHV4 log")? ^= 0xFF;
    assert!(HindsightV4l2Log::from_canonical_bytes(&tampered).is_err());

    // 2. Offline replay with ZERO `/dev/video*` access!
    let replay_transport = HindsightReplayTransport::from_canonical_bytes(&encoded)?;
    let mut replay = V4l2NegotiatedSession::negotiate_and_start(
        replay_transport,
        "cam-hindsight-replay",
        req,
        &mut accountant,
        Generation(2),
        now,
        false,
        &never_cancelled,
    )?;

    let rep_s1 = replay.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
    let rep_s2 = replay.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;
    let rep_gap = replay.poll_next_frame(4, 10, &mut accountant, now, &never_cancelled)?;

    assert_eq!(live_s1, rep_s1, "replay frame 1 must match byte-for-byte");
    assert_eq!(live_s2, rep_s2, "replay frame 2 must match byte-for-byte");
    assert_eq!(live_gap, rep_gap, "replay coverage gap must match exactly");
    Ok(())
}

#[test]
fn rc_t86_07_fifty_eagain_burst_and_truncated_mjpeg_quarantine_then_clean_recovery() -> TestResult {
    let base_wall: i128 = 1_760_200_000_000_000_000;
    let mut steps = vec![V4l2FixtureStep::WouldBlock; 50];
    steps.push(V4l2FixtureStep::Frame(V4l2DequeuedFrame {
        sequence: 1,
        kernel_monotonic_ns: 100_000_000,
        wall_bracket_before_ns: base_wall,
        wall_bracket_after_ns: base_wall + 50_000,
        payload: truncated_mjpeg_sos_without_eoi(99),
    }));
    steps.push(V4l2FixtureStep::Frame(V4l2DequeuedFrame {
        sequence: 2,
        kernel_monotonic_ns: 133_000_000,
        wall_bracket_before_ns: base_wall + 33_000_000,
        wall_bracket_after_ns: base_wall + 33_050_000,
        payload: valid_mjpeg_frame(42),
    }));

    let req = V4l2FormatRequest {
        fourcc: *b"MJPG",
        width: 640,
        height: 480,
        max_frame_bytes: 256 * 1024,
        ring_buffer_count: 2,
    };
    let mut accountant = test_accountant(8 * 1024 * 1024)?;
    let now = TimestampNs(base_wall);
    let mut session = V4l2NegotiatedSession::negotiate_and_start(
        V4l2FixtureTransport::new_mjpeg(640, 480, steps),
        "cam-eagain",
        req,
        &mut accountant,
        Generation(1),
        now,
        true,
        &never_cancelled,
    )?;

    // Bounded anti-spin check: with max_eagain_waits = 20, first two polls yield PendingBackoff
    // without unbounded spinning (20 + 20 = 40 waits), then 3rd poll absorbs remaining 10 waits
    // and quarantines the truncated MJPEG frame!
    let p1 = session.poll_next_frame(20, 5, &mut accountant, now, &never_cancelled)?;
    assert_eq!(p1, V4l2SessionStep::PendingBackoff { eagain_waits: 20 });

    let p2 = session.poll_next_frame(20, 5, &mut accountant, now, &never_cancelled)?;
    assert_eq!(p2, V4l2SessionStep::PendingBackoff { eagain_waits: 20 });

    let p3 = session.poll_next_frame(20, 5, &mut accountant, now, &never_cancelled)?;
    assert_eq!(
        p3,
        V4l2SessionStep::FrameQuarantined {
            delta: V4l2HealthDelta::FrameTruncated {
                sequence: 1,
                observed_bytes: truncated_mjpeg_sos_without_eoi(99).len(),
                reason: "mjpeg_truncated_missing_eoi_ffd9",
            },
            eagain_waits_absorbed: 10,
        }
    );

    // 4th poll recovers cleanly on the subsequent valid MJPEG frame!
    let p4 = session.poll_next_frame(20, 5, &mut accountant, now, &never_cancelled)?;
    match p4 {
        V4l2SessionStep::Frame(frame) => {
            assert_eq!(frame.sequence, 2);
            assert_eq!(frame.raw_bytes, valid_mjpeg_frame(42));
            assert_eq!(
                frame.custody_sha256,
                ContentDigest::sha256(&valid_mjpeg_frame(42))
            );
        }
        other => return Err(format!("expected clean recovery on frame 2, got {other:?}").into()),
    }

    session.stop(&mut accountant, now);
    assert_eq!(accountant.live_buffers(), 0);
    Ok(())
}
