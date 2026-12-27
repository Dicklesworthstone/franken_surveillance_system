#![forbid(unsafe_code)]
//! `RC-T07` — Linux V4L2/UVC capture, hot-unplug/replug `NotObservable` gap recording,
//! `/proc/self/fd` `INV-008` zero-audio-endpoint proof, BT.601/BT.709 limited/full-range
//! FFmpeg laboratory oracle differential verification (`<= 1 LSB`), and honest Tuya
//! `unsupported_oem_iotbing` contract verification.
//!
//! Emits mandatory 14-field structured JSONL records to `$FSS_TEST_LOG_DIR/rc-t07_uvc_v4l2_*.jsonl`.

use std::error::Error;
use std::fs::{self, File, OpenOptions};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_core::effect::EffectAuthority;
use fss_core::{ContentDigest, KnowledgeState, ProvenanceClass, ResourcePressure, TimestampNs};
use fss_reference::adapter_uvc::{
    CAP_UVC_ENUMERATE, UVC_GUID_YUY2, UvcAudioInterfaceState, UvcPixelFormat,
};
use fss_reference::adapter_uvc_mode::{
    CAP_UVC_NEGOTIATE, UvcControlRevision, UvcModeNegotiationReceipt, UvcModePolicy,
    UvcNegotiationOutcome, UvcProbeStageResult, commit_verified_probe_reply,
};
use fss_reference::adapter_uvc_session::{CAP_UVC_CAPTURE, UvcSessionState};
use fss_reference::adapter_uvc_v4l2::{
    LinuxV4l2CaptureDriver, V4l2CaptureError, V4l2PollOutcome, audit_process_no_audio_fds,
    enumerate_and_stage_sysfs_uvc_mode, probe_host_v4l2_environment, validate_video_device_path,
};
use fss_reference::ingest::privacy_mask::ColorimetrySpec;
use fss_reference::ingest::recorded_decode::video_rgb::{
    VideoColorMatrix, i420_to_rgb_with_matrix,
};
use fss_reference::ingest::tuya::{TUYA_VIDEO_CAPABILITY_STATUS, TuyaAdapterDiscoveryStatus};

fn jsonl_path() -> Option<PathBuf> {
    let dir = std::env::var_os("FSS_TEST_LOG_DIR")?;
    let mut p = PathBuf::from(dir);
    let _ = fs::create_dir_all(&p);
    let run_id = std::env::var("FSS_RUN_ID").unwrap_or_else(|_| "local".to_owned());
    p.push(format!("rc-t07_uvc_v4l2_{run_id}.jsonl"));
    Some(p)
}

#[allow(clippy::too_many_arguments)]
fn log_step(
    test_name: &str,
    step_id: &str,
    seed: u64,
    latency_ms: f64,
    input_digest: &str,
    output_digest: &str,
    outcome: &str,
    error_code: &str,
    detail: &str,
) {
    let Some(path) = jsonl_path() else {
        return;
    };
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let line = format!(
        "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T07\",\"test_name\":\"{}\",\"step_id\":\"{}\",\
\"correlation_id\":\"rc-t07:{}:{}\",\"plane\":\"authority\",\"seed\":{seed},\
\"latency_ms\":{latency_ms:.3},\"obligations_open\":0,\"input_digest\":\"{}\",\
\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":\"{}\",\"detail\":\"{}\"}}\n",
        esc(test_name),
        esc(step_id),
        esc(test_name),
        esc(step_id),
        esc(input_digest),
        esc(output_digest),
        esc(outcome),
        esc(error_code),
        esc(detail)
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn temp_test_dir(tag: &str) -> TestResult<PathBuf> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir =
        std::env::temp_dir().join(format!("fss_rc_t07_{tag}_{}_{}", std::process::id(), nanos));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Builds valid UVC 1.5 VS_FORMAT_MJPEG + VS_FRAME_MJPEG (64x64@30fps) and
/// VS_FORMAT_UNCOMPRESSED(YUY2) + VS_FRAME_UNCOMPRESSED(16x16@30fps) descriptors.
fn build_synthetic_uvc_vs_descriptors() -> Vec<u8> {
    let mut out = Vec::new();
    // VS_FORMAT_MJPEG (subtype 0x06): 11 bytes
    out.extend_from_slice(&[
        11, 0x24, 0x06, 1, // bFormatIndex = 1
        1, // bNumFrameDescriptors = 1
        0x01, 1, 0, 0, 0, 0,
    ]);
    // VS_FRAME_MJPEG (subtype 0x07): 30 bytes (1 discrete interval = 333_333 * 100ns = 30fps)
    let mut mjpeg_frame = vec![0_u8; 30];
    mjpeg_frame[0] = 30;
    mjpeg_frame[1] = 0x24;
    mjpeg_frame[2] = 0x07;
    mjpeg_frame[3] = 1; // bFrameIndex = 1
    mjpeg_frame[5..7].copy_from_slice(&64_u16.to_le_bytes());
    mjpeg_frame[7..9].copy_from_slice(&64_u16.to_le_bytes());
    mjpeg_frame[21..25].copy_from_slice(&333_333_u32.to_le_bytes());
    mjpeg_frame[25] = 1; // 1 discrete interval
    mjpeg_frame[26..30].copy_from_slice(&333_333_u32.to_le_bytes());
    out.extend_from_slice(&mjpeg_frame);

    // VS_FORMAT_UNCOMPRESSED (subtype 0x04): 27 bytes (YUY2 GUID)
    let mut yuyv_fmt = vec![0_u8; 27];
    yuyv_fmt[0] = 27;
    yuyv_fmt[1] = 0x24;
    yuyv_fmt[2] = 0x04;
    yuyv_fmt[3] = 2; // bFormatIndex = 2
    yuyv_fmt[4] = 1; // bNumFrameDescriptors = 1
    yuyv_fmt[5..21].copy_from_slice(&UVC_GUID_YUY2);
    yuyv_fmt[21] = 16; // bBitsPerPixel
    yuyv_fmt[22] = 1;
    out.extend_from_slice(&yuyv_fmt);

    // VS_FRAME_UNCOMPRESSED (subtype 0x05): 30 bytes (16x16 @ 30fps)
    let mut yuyv_frame = vec![0_u8; 30];
    yuyv_frame[0] = 30;
    yuyv_frame[1] = 0x24;
    yuyv_frame[2] = 0x05;
    yuyv_frame[3] = 1;
    yuyv_frame[5..7].copy_from_slice(&16_u16.to_le_bytes());
    yuyv_frame[7..9].copy_from_slice(&16_u16.to_le_bytes());
    yuyv_frame[21..25].copy_from_slice(&333_333_u32.to_le_bytes());
    yuyv_frame[25] = 1;
    yuyv_frame[26..30].copy_from_slice(&333_333_u32.to_le_bytes());
    out.extend_from_slice(&yuyv_frame);

    out
}

fn populate_mock_sysfs_v4l2_with_sibling_audio(root: &Path) -> TestResult<PathBuf> {
    let sysfs_v4l = root.join("sys/class/video4linux");
    let usb_dev = root.join("usb_device_1_2");
    let uvc_iface = usb_dev.join("1-2:1.0");
    let uac_iface = usb_dev.join("1-2:1.2");
    fs::create_dir_all(&uvc_iface)?;
    fs::create_dir_all(&uac_iface)?;

    // Parent USB device identity (note raw serial will be SHA-256 hashed, NEVER stored clear!).
    fs::write(usb_dev.join("idVendor"), "046d\n")?;
    fs::write(usb_dev.join("idProduct"), "085e\n")?;
    fs::write(usb_dev.join("bcdDevice"), "0317\n")?;
    fs::write(usb_dev.join("busnum"), "1\n")?;
    fs::write(usb_dev.join("devnum"), "2\n")?;
    fs::write(usb_dev.join("manufacturer"), "LabUVC\n")?;
    fs::write(usb_dev.join("product"), "CompositeCamWithMic\n")?;
    fs::write(usb_dev.join("serial"), "SENSITIVE-USB-SERIAL-9999\n")?;

    // UVC video interface (`0e`) + sibling USB Audio Class (`01`) interface!
    fs::write(uvc_iface.join("bInterfaceClass"), "0e\n")?;
    fs::write(
        uvc_iface.join("uvc_vs_descriptors.bin"),
        build_synthetic_uvc_vs_descriptors(),
    )?;
    fs::write(uac_iface.join("bInterfaceClass"), "01\n")?;

    let video0 = sysfs_v4l.join("video0");
    fs::create_dir_all(&video0)?;
    fs::write(video0.join("index"), "0\n")?;
    fs::write(video0.join("name"), "LabUVC CompositeCam\n")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&uvc_iface, video0.join("device"))?;

    Ok(sysfs_v4l)
}

fn minimal_mjpeg_frame(tag: u8) -> Vec<u8> {
    vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, tag, 0x42, 0xFF, 0xD9]
}

fn authority(cap: &str) -> EffectAuthority {
    EffectAuthority {
        principal: "principal:rc-t07-test".to_owned(),
        capability: cap.to_owned(),
        lease_fence: None,
    }
}

// A loopback reply belongs only to the deterministic lifecycle fixture.
fn commit_fixture_probe(
    stage: Option<UvcProbeStageResult>,
    policy: &UvcModePolicy,
    now: TimestampNs,
) -> TestResult<UvcModeNegotiationReceipt> {
    let Some(UvcProbeStageResult::Staged {
        probe,
        staged_receipt,
    }) = stage
    else {
        return Err("expected a staged fixture probe".into());
    };
    staged_receipt.verify()?;
    assert_eq!(staged_receipt.outcome, UvcNegotiationOutcome::StagedProbe);
    assert!(staged_receipt.committed_control.is_none());
    let committed = commit_verified_probe_reply(
        &probe,
        policy,
        policy.policy_generation,
        &authority(CAP_UVC_NEGOTIATE),
        &probe.probe_wire_bytes(),
        now,
        ResourcePressure::Nominal,
        false,
    )?;
    committed.verify()?;
    assert_eq!(committed.outcome, UvcNegotiationOutcome::CommittedMode);
    Ok(committed)
}

#[test]
fn rc_t07_linux_v4l2_uvc_capture_hot_unplug_replug_and_inv008_zero_audio_audit() -> TestResult {
    let t0 = Instant::now();
    let dir = temp_test_dir("v4l2_lifecycle")?;
    let sysfs_v4l = populate_mock_sysfs_v4l2_with_sibling_audio(&dir)?;

    // 1. INV-008 fail-closed device path refusal (audio endpoints & traversal).
    for bad in [
        Path::new("/dev/snd/pcmC0D0c"),
        Path::new("/dev/audio0"),
        Path::new("/dev/dsp"),
        Path::new("/dev/video0/../../dev/snd/controlC0"),
    ] {
        let Err(err) = validate_video_device_path(bad, None) else {
            return Err(format!("expected refusal for {}", bad.display()).into());
        };
        assert!(
            matches!(
                err,
                V4l2CaptureError::AudioEndpointForbidden(_)
                    | V4l2CaptureError::InvalidDevicePath(_)
            ),
            "expected audio/path refusal for {}, got {err:?}",
            bad.display()
        );
    }

    // 2. Enumerate & commit MJPEG mode on generation 1 via FSS-038 + FSS-039.
    let policy = UvcModePolicy {
        policy_generation: 1,
        preferred_formats: vec![UvcPixelFormat::Mjpeg],
        min_width: 16,
        max_width: 1920,
        min_height: 16,
        max_height: 1080,
        target_width: 64,
        target_height: 64,
        min_interval_100ns: 166_666,
        max_interval_100ns: 1_000_000,
        max_bandwidth_bytes_per_sec: 16 * 1024 * 1024,
        max_frame_bytes: 2 * 1024 * 1024,
        max_payload_transfer_bytes: 32 * 1024,
        max_firmware_interval_relaxation_pct: 10,
        control_revision: UvcControlRevision::Uvc15,
        require_audio_off: true,
    };
    let t_start = TimestampNs(1_760_000_000_000_000_000);
    let (enum_rcpt, stage) = enumerate_and_stage_sysfs_uvc_mode(
        &sysfs_v4l,
        &policy,
        1,
        &authority(CAP_UVC_ENUMERATE),
        &authority(CAP_UVC_NEGOTIATE),
        t_start,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(enum_rcpt.devices.len(), 1);
    assert_eq!(
        enum_rcpt.devices[0].audio_state,
        UvcAudioInterfaceState::AudioPresentUnclaimed,
        "sibling UAC audio interface MUST be detected yet strictly unclaimed"
    );
    assert!(!enum_rcpt.devices[0].audio_capture_enabled);
    let mode_g1 = commit_fixture_probe(stage, &policy, t_start)?;
    assert!(mode_g1.audio_off_verified);
    assert!(!mode_g1.audio_capture_enabled);

    // 3. Create generation-1 capture node carrying 2 MJPEG frames followed by unplug EOF.
    let dev_g1 = dir.join("video0_gen1");
    {
        let mut f = File::create(&dev_g1)?;
        f.write_all(&minimal_mjpeg_frame(1))?;
        f.write_all(&minimal_mjpeg_frame(2))?;
    }

    let mut driver = LinuxV4l2CaptureDriver::open(
        &dev_g1,
        Some(dir.clone()),
        &mode_g1,
        1,
        16,
        &authority(CAP_UVC_CAPTURE),
        t_start,
        ResourcePressure::Nominal,
        1_000_000,
    )?;
    assert_eq!(
        driver.state(),
        UvcSessionState::FirstFramePending,
        "adapter acceptance != streaming"
    );

    // Poll frame 1 -> FirstFramePending -> Streaming
    let f1 = driver.poll_frame(
        TimestampNs(t_start.0 + 33_000_000),
        ResourcePressure::Nominal,
    )?;
    match f1 {
        V4l2PollOutcome::Frame { custody, raw_bytes } => {
            assert_eq!(custody.stream_generation, 1);
            assert_eq!(custody.sequence, 1);
            assert_eq!(custody.provenance, ProvenanceClass::Observed);
            assert_eq!(custody.audio_bytes_retained, 0);
            assert_eq!(raw_bytes, minimal_mjpeg_frame(1));
        }
        other => return Err(format!("expected frame 1, got {other:?}").into()),
    }
    assert_eq!(driver.state(), UvcSessionState::Streaming);

    // Poll frame 2
    let f2 = driver.poll_frame(
        TimestampNs(t_start.0 + 66_000_000),
        ResourcePressure::Nominal,
    )?;
    assert!(matches!(f2, V4l2PollOutcome::Frame { .. }));

    // Poll 3 hits EOF -> hot-unplug NotObservable gap!
    let unplug = driver.poll_frame(
        TimestampNs(t_start.0 + 100_000_000),
        ResourcePressure::Nominal,
    )?;
    match unplug {
        V4l2PollOutcome::Unplugged {
            knowledge_state,
            absence_certifiable,
            ..
        } => {
            assert_eq!(knowledge_state, KnowledgeState::NotObservable);
            assert!(
                !absence_certifiable,
                "hot-unplug gap can NEVER certify absence"
            );
        }
        other => return Err(format!("expected hot-unplug gap, got {other:?}").into()),
    }
    assert_eq!(driver.state(), UvcSessionState::UnpluggedCoverageGap);

    // 4. Stale generation replug MUST fail closed!
    let Err(stale_err) = driver.replug_device(
        &dev_g1,
        &mode_g1,
        1,
        TimestampNs(t_start.0 + 150_000_000),
        ResourcePressure::Nominal,
    ) else {
        return Err("stale generation replug must fail closed".into());
    };
    assert!(matches!(stale_err, V4l2CaptureError::Session(_)));

    // 5. Replug on strictly higher generation = 2 with fresh device file -> FirstFramePending -> Streaming!
    let (_enum2, stage) = enumerate_and_stage_sysfs_uvc_mode(
        &sysfs_v4l,
        &policy,
        2,
        &authority(CAP_UVC_ENUMERATE),
        &authority(CAP_UVC_NEGOTIATE),
        TimestampNs(t_start.0 + 200_000_000),
        ResourcePressure::Nominal,
    )?;
    let mode_g2 = commit_fixture_probe(stage, &policy, TimestampNs(t_start.0 + 200_000_000))?;
    let dev_g2 = dir.join("video0_gen2");
    {
        let mut f = File::create(&dev_g2)?;
        f.write_all(&minimal_mjpeg_frame(3))?;
    }
    driver.replug_device(
        &dev_g2,
        &mode_g2,
        1,
        TimestampNs(t_start.0 + 210_000_000),
        ResourcePressure::Nominal,
    )?;
    assert_eq!(driver.state(), UvcSessionState::FirstFramePending);
    assert_eq!(driver.stream_generation(), 2);

    let f3 = driver.poll_frame(
        TimestampNs(t_start.0 + 240_000_000),
        ResourcePressure::Nominal,
    )?;
    match f3 {
        V4l2PollOutcome::Frame { custody, .. } => {
            assert_eq!(custody.stream_generation, 2);
            assert_eq!(custody.sequence, 1);
            assert_eq!(custody.audio_bytes_retained, 0);
        }
        other => return Err(format!("expected frame 3 on gen 2, got {other:?}").into()),
    }

    // 6. Finalize and prove INV-008 via live /proc/self/fd audit!
    let (receipt, fd_audit) = driver.cancel_and_finalize(TimestampNs(t_start.0 + 300_000_000))?;
    assert_eq!(receipt.frames_admitted, 3);
    assert_eq!(receipt.reconnect_count, 1);
    assert_eq!(receipt.latest_stream_generation, 2);
    assert_eq!(receipt.coverage_gaps.len(), 1);
    assert!(!receipt.coverage_gaps[0].absence_certifiable);
    assert!(receipt.audio_off_verified);
    assert_eq!(receipt.audio_bytes_retained, 0);
    assert_eq!(receipt.audio_artifacts_emitted, 0);
    assert!(fd_audit.audio_isolation_verified);
    assert_eq!(fd_audit.audio_fds_open, 0);
    assert!(
        !format!("{receipt:?}").contains("SENSITIVE-USB-SERIAL-9999"),
        "raw USB serial must NEVER leak into receipt"
    );

    // 7. Honest host probe check (reports hardware_unavailable honestly when /dev/video* is absent).
    let probe = probe_host_v4l2_environment();
    assert!(probe.audio_fd_audit.audio_isolation_verified);

    // More than one candidate requires explicit selection, even for identical models.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(sysfs_v4l.join("video0"), sysfs_v4l.join("video1"))?;
        let (multiple, stage) = enumerate_and_stage_sysfs_uvc_mode(
            &sysfs_v4l,
            &policy,
            3,
            &authority(CAP_UVC_ENUMERATE),
            &authority(CAP_UVC_NEGOTIATE),
            TimestampNs(t_start.0 + 400_000_000),
            ResourcePressure::Nominal,
        )?;
        assert_eq!(multiple.devices.len(), 2);
        assert!(stage.is_none());
    }
    let _ = fs::remove_dir_all(&dir);

    log_step(
        "rc_t07_linux_v4l2_uvc_capture_hot_unplug_replug_and_inv008_zero_audio_audit",
        "v4l2_hot_unplug_replug_and_audio_fd_audit",
        1,
        t0.elapsed().as_secs_f64() * 1000.0,
        &mode_g1.receipt_digest.to_string(),
        &receipt.receipt_digest.to_string(),
        "passed",
        "",
        &format!(
            "frames=3,reconnects=1,audio_fds_open={},host_v4l2_status={}",
            fd_audit.audio_fds_open,
            probe.status.as_str()
        ),
    );
    Ok(())
}

#[test]
fn rc_t07_bt601_vs_bt709_limited_and_full_range_ffmpeg_oracle_1lsb_differential() -> TestResult {
    let t0 = Instant::now();
    // Verify VUI selection rules across all 4 modes + SD/HD fallback.
    assert_eq!(
        VideoColorMatrix::from_vui(Some(false), Some(1), [640, 480]),
        VideoColorMatrix::Bt709Limited
    );
    assert_eq!(
        VideoColorMatrix::from_vui(Some(true), Some(1), [640, 480]),
        VideoColorMatrix::Bt709Full
    );
    assert_eq!(
        VideoColorMatrix::from_vui(Some(false), Some(6), [1920, 1080]),
        VideoColorMatrix::Bt601Limited
    );
    assert_eq!(
        VideoColorMatrix::from_vui(Some(true), Some(5), [1920, 1080]),
        VideoColorMatrix::Bt601Full
    );
    assert_eq!(
        VideoColorMatrix::from_vui(None, None, [1920, 1080]),
        VideoColorMatrix::Bt709Limited
    );
    assert_eq!(
        VideoColorMatrix::from_vui(Some(true), None, [1920, 1080]),
        VideoColorMatrix::Bt709Full
    );
    assert_eq!(
        VideoColorMatrix::Bt709Limited.to_colorimetry_spec(),
        ColorimetrySpec::Bt709Limited
    );
    assert_eq!(
        VideoColorMatrix::Bt709Full.to_colorimetry_spec(),
        ColorimetrySpec::Bt709Full
    );

    // Build a deterministic 32x32 4:2:0 YCbCr test grid spanning limited & full range chroma.
    let w = 32_usize;
    let h = 32_usize;
    let mut y_plane = vec![0_u8; w * h];
    let mut cb_plane = vec![0_u8; (w / 2) * (h / 2)];
    let mut cr_plane = vec![0_u8; (w / 2) * (h / 2)];
    for cy in 0..(h / 2) {
        for cx in 0..(w / 2) {
            let cb = (32 + cx * 12).min(232) as u8;
            let cr = (32 + cy * 12).min(232) as u8;
            cb_plane[cy * (w / 2) + cx] = cb;
            cr_plane[cy * (w / 2) + cx] = cr;
            let y_val = (24 + ((cx + cy) * 6)).min(232) as u8;
            for dy in 0..2 {
                for dx in 0..2 {
                    y_plane[(cy * 2 + dy) * w + (cx * 2 + dx)] = y_val;
                }
            }
        }
    }
    let mut yuv_concat = Vec::with_capacity(y_plane.len() + cb_plane.len() + cr_plane.len());
    yuv_concat.extend_from_slice(&y_plane);
    yuv_concat.extend_from_slice(&cb_plane);
    yuv_concat.extend_from_slice(&cr_plane);

    // Exact floating-point ITU-R BT.601 & BT.709 mathematical oracle check (always runs!)
    // AND real FFmpeg swscale laboratory oracle check whenever `/usr/bin/ffmpeg` is installed!
    let ffmpeg_available = Command::new("ffmpeg")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    let cases = [
        (
            VideoColorMatrix::Bt601Limited,
            "bt601",
            "tv",
            1.402,
            0.344_136_286,
            0.714_136_286,
            1.772,
            false,
        ),
        (
            VideoColorMatrix::Bt601Full,
            "bt601",
            "pc",
            1.402,
            0.344_136_286,
            0.714_136_286,
            1.772,
            true,
        ),
        (
            VideoColorMatrix::Bt709Limited,
            "bt709",
            "tv",
            1.5748,
            0.187_324_273,
            0.468_124_273,
            1.8556,
            false,
        ),
        (
            VideoColorMatrix::Bt709Full,
            "bt709",
            "pc",
            1.5748,
            0.187_324_273,
            0.468_124_273,
            1.8556,
            true,
        ),
    ];

    let mut max_math_err = 0_u8;
    let mut max_ffmpeg_err = 0_u8;
    for (matrix, ff_mat, ff_range, k_r_cr, k_g_cb, k_g_cr, k_b_cb, is_full) in cases {
        let rust_rgb =
            i420_to_rgb_with_matrix(&y_plane, &cb_plane, &cr_plane, [w as u32, h as u32], matrix)?;

        // 1. Exact IEEE-754 f64 ITU-R reference check (must be <= 1 LSB!).
        for py in 0..h {
            for px in 0..w {
                let y = f64::from(y_plane[py * w + px]);
                let cb = f64::from(cb_plane[(py / 2) * (w / 2) + (px / 2)]) - 128.0;
                let cr = f64::from(cr_plane[(py / 2) * (w / 2) + (px / 2)]) - 128.0;
                let (yf, cbf, crf) = if is_full {
                    (y, cb, cr)
                } else {
                    (
                        (y - 16.0) * (255.0 / 219.0),
                        cb * (255.0 / 224.0),
                        cr * (255.0 / 224.0),
                    )
                };
                let ref_r = (yf + k_r_cr * crf).round().clamp(0.0, 255.0) as u8;
                let ref_g = (yf - k_g_cb * cbf - k_g_cr * crf).round().clamp(0.0, 255.0) as u8;
                let ref_b = (yf + k_b_cb * cbf).round().clamp(0.0, 255.0) as u8;
                let base = (py * w + px) * 3;
                let er = rust_rgb[base].abs_diff(ref_r);
                let eg = rust_rgb[base + 1].abs_diff(ref_g);
                let eb = rust_rgb[base + 2].abs_diff(ref_b);
                max_math_err = max_math_err.max(er).max(eg).max(eb);
            }
        }
        assert!(
            max_math_err <= 1,
            "matrix {matrix:?} exceeded 1 LSB vs exact ITU-R formula: max_err={max_math_err}"
        );

        // 2. Real FFmpeg laboratory oracle check (<= 1 LSB across all 3072 RGB channel values!).
        if ffmpeg_available {
            let mut child = Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-f",
                    "rawvideo",
                    "-pix_fmt",
                    "yuv420p",
                    "-s:v",
                    "32x32",
                    "-i",
                    "pipe:0",
                    "-vf",
                    &format!(
                        "scale=in_color_matrix={ff_mat}:in_range={ff_range}:out_range=pc:flags=neighbor+accurate_rnd+full_chroma_int+bitexact"
                    ),
                    "-f",
                    "rawvideo",
                    "-pix_fmt",
                    "rgb24",
                    "pipe:1",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            child
                .stdin
                .take()
                .ok_or("ffmpeg stdin missing")?
                .write_all(&yuv_concat)?;
            let out = child.wait_with_output()?;
            assert!(
                out.status.success(),
                "ffmpeg failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout.len(), rust_rgb.len());
            let mut matrix_ff_err = 0_u8;
            for (r, f) in rust_rgb.iter().zip(out.stdout.iter()) {
                matrix_ff_err = matrix_ff_err.max(r.abs_diff(*f));
            }
            assert!(
                matrix_ff_err <= 1,
                "matrix {matrix:?} exceeded 1 LSB vs FFmpeg oracle: max_err={matrix_ff_err}"
            );
            max_ffmpeg_err = max_ffmpeg_err.max(matrix_ff_err);
        }
    }

    // Verify BT.601 vs BT.709 actually differ materially on saturated chroma (regression guard!).
    let rgb601 = i420_to_rgb_with_matrix(
        &y_plane,
        &cb_plane,
        &cr_plane,
        [w as u32, h as u32],
        VideoColorMatrix::Bt601Limited,
    )?;
    let rgb709 = i420_to_rgb_with_matrix(
        &y_plane,
        &cb_plane,
        &cr_plane,
        [w as u32, h as u32],
        VideoColorMatrix::Bt709Limited,
    )?;
    let max_601_vs_709 = rgb601
        .iter()
        .zip(rgb709.iter())
        .map(|(a, b)| a.abs_diff(*b))
        .max()
        .unwrap_or(0);
    assert!(
        max_601_vs_709 >= 15,
        "BT.601 and BT.709 must diverge cleanly on saturated chroma, got {max_601_vs_709}"
    );

    log_step(
        "rc_t07_bt601_vs_bt709_limited_and_full_range_ffmpeg_oracle_1lsb_differential",
        "colorimetry_4_matrices_oracle",
        709,
        t0.elapsed().as_secs_f64() * 1000.0,
        &ContentDigest::sha256(&yuv_concat).to_string(),
        &ContentDigest::sha256(&rgb709).to_string(),
        "passed",
        "",
        &format!(
            "max_math_err={max_math_err},max_ffmpeg_err={max_ffmpeg_err},ffmpeg={ffmpeg_available},bt601_vs_bt709_delta={max_601_vs_709}"
        ),
    );
    Ok(())
}

#[test]
fn rc_t07_honest_tuya_capability_status_and_proc_fd_baseline() -> TestResult {
    let t0 = Instant::now();
    let tuya = TuyaAdapterDiscoveryStatus::lan_dps_only("tuya-dev-01", "3.4");
    assert_eq!(tuya.video_capability_status, TUYA_VIDEO_CAPABILITY_STATUS);
    assert_eq!(tuya.video_capability_status, "unsupported_oem_iotbing");
    assert!(!tuya.video_stream_supported);
    assert!(tuya.dps_events_supported);

    let audit = audit_process_no_audio_fds()?;
    assert!(audit.audio_isolation_verified);
    assert_eq!(audit.audio_fds_open, 0);

    log_step(
        "rc_t07_honest_tuya_capability_status_and_proc_fd_baseline",
        "tuya_honest_capability",
        34,
        t0.elapsed().as_secs_f64() * 1000.0,
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "passed",
        "",
        "tuya=unsupported_oem_iotbing,audio_fds_open=0",
    );
    Ok(())
}
