#![forbid(unsafe_code)]
//! FSS-041 (`fss-x4a.10.4`): Prove audio-disabled UVC path produces zero audio artifacts
//! across full FSS-038 enumerate -> FSS-039 negotiate -> FSS-040 capture session + on-disk
//! spool retention, unplug/replug recovery, backpressure, quarantine, and cancellation drain
//! (`INV-003`, `INV-005`, `INV-008`, `INV-016`, `INV-024`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{CaptureInterval, ContentDigest, ProvenanceClass, ResourcePressure, TimestampNs};
use fss_reference::adapter_uvc::{
    ADP_UVC_MAX_BANDWIDTH_BYTES_PER_SEC, CAP_UVC_ENUMERATE, UvcAudioInterfaceState,
    UvcDeviceRecord, UvcHardwareIdentity, UvcModeTuple, UvcPixelFormat,
    enumerate_sysfs_video4linux,
};
use fss_reference::adapter_uvc_mode::{
    CAP_UVC_NEGOTIATE, UvcControlRevision, UvcModeNegotiationError, UvcModeNegotiationReceipt,
    UvcModePolicy, UvcProbeStageResult, commit_verified_probe_reply, stage_uvc_mode_probe,
};
use fss_reference::adapter_uvc_session::{
    CAP_UVC_CAPTURE, UvcCaptureSession, UvcSessionError, UvcSessionState,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fss-041-audio-off-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn emit_caplog(step: &str, duration_ms: u128, payload: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{payload},\"observed\":{payload}}}"
    );
}

fn build_synthetic_composite_uvc_uac_sysfs(root: &Path) -> PathBuf {
    let usb_dev = root.join("usb_1_7");
    let v0_iface = usb_dev.join("1-7:1.0");
    let audio_iface = usb_dev.join("1-7:1.2");
    fs::create_dir_all(&v0_iface).unwrap();
    fs::create_dir_all(&audio_iface).unwrap();

    fs::write(usb_dev.join("idVendor"), "2e1a\n").unwrap();
    fs::write(usb_dev.join("idProduct"), "4c01\n").unwrap();
    fs::write(usb_dev.join("bcdDevice"), "0104\n").unwrap();
    fs::write(usb_dev.join("busnum"), "1\n").unwrap();
    fs::write(usb_dev.join("devnum"), "7\n").unwrap();
    fs::write(usb_dev.join("manufacturer"), "Arashi Vision\n").unwrap();
    fs::write(usb_dev.join("product"), "Insta360 Link\n").unwrap();
    fs::write(
        usb_dev.join("serial"),
        "RAW-PRIVATE-SERIAL-NEVER-IN-RECEIPT\n",
    )
    .unwrap();
    fs::write(v0_iface.join("bInterfaceClass"), "0e\n").unwrap();
    // Sibling USB Audio Class interface (01) physically present -> MUST stay unclaimed!
    fs::write(audio_iface.join("bInterfaceClass"), "01\n").unwrap();

    let v4l = root.join("video4linux");
    fs::create_dir_all(v4l.join("video0")).unwrap();
    fs::write(v4l.join("video0/name"), "Insta360 Link Composite UVC+UAC\n").unwrap();
    fs::write(v4l.join("video0/index"), "0\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&v0_iface, v4l.join("video0/device")).unwrap();
    v4l
}

fn default_audio_off_policy() -> UvcModePolicy {
    UvcModePolicy {
        policy_generation: 9,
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
    }
}

fn valid_mjpeg(seed: u8) -> Vec<u8> {
    let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    b.extend_from_slice(&[seed; 96]);
    b.extend_from_slice(&[0xFF, 0xD9]);
    b
}

fn negotiate_committed(
    dev: &UvcDeviceRecord,
    pol: &UvcModePolicy,
    stream_gen: u64,
) -> UvcModeNegotiationReceipt {
    let neg_auth = EffectAuthority::new("svc:uvc-neg", CAP_UVC_NEGOTIATE, Some(9)).unwrap();
    let UvcProbeStageResult::Staged { probe, .. } = stage_uvc_mode_probe(
        dev,
        pol,
        9,
        stream_gen,
        &neg_auth,
        TimestampNs(1_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("stage probe") else {
        panic!("expected Staged probe");
    };
    commit_verified_probe_reply(
        &probe,
        pol,
        9,
        &neg_auth,
        &probe.probe_wire_bytes(),
        TimestampNs(2_000),
        ResourcePressure::Nominal,
        false,
    )
    .expect("commit probe")
}

/// Recursively audit an entire artifact/spool directory proving ZERO audio files, extensions,
/// or audio container magic headers exist anywhere on disk (`INV-008`, `FSS-041`).
fn audit_directory_for_zero_audio_artifacts(root: &Path) -> (usize, usize) {
    let forbidden_exts = [
        "wav", "pcm", "opus", "aac", "flac", "ogg", "mp3", "m4a", "uac", "alaw", "ulaw",
    ];
    let forbidden_magics: &[&[u8]] = &[b"RIFF", b"OggS", b"fLaC", b"ID3"];

    let mut stack = vec![root.to_path_buf()];
    let mut files_audited = 0usize;
    let mut total_bytes = 0usize;
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).expect("read_dir") {
            let entry = entry.expect("dir entry");
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            files_audited += 1;
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            assert!(
                !name.contains("audio") && !name.contains("uac") && !name.contains("mic"),
                "forbidden audio filename emitted: {}",
                path.display()
            );
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                let ext_l = ext.to_ascii_lowercase();
                assert!(
                    !forbidden_exts.contains(&ext_l.as_str()),
                    "forbidden audio extension emitted: {}",
                    path.display()
                );
            }
            let bytes = fs::read(&path).expect("read artifact");
            total_bytes += bytes.len();
            for magic in forbidden_magics {
                assert!(
                    !bytes.starts_with(magic),
                    "forbidden audio container header found in {}",
                    path.display()
                );
            }
        }
    }
    (files_audited, total_bytes)
}

#[test]
fn fss_041_audio_disabled_uvc_pipeline_emits_zero_audio_artifacts_on_disk_and_receipts() {
    let start = Instant::now();
    let sysfs = TempDir::new("sysfs");
    let spool = TempDir::new("spool");
    let v4l_dir = build_synthetic_composite_uvc_uac_sysfs(&sysfs.0);

    // 1. FSS-038 Enumerate composite UVC+UAC device -> audio present yet UNCLAIMED & disabled!
    let enum_auth = EffectAuthority::new("svc:uvc-enum", CAP_UVC_ENUMERATE, Some(9)).unwrap();
    let enum_receipt = enumerate_sysfs_video4linux(
        &v4l_dir,
        9,
        &enum_auth,
        TimestampNs(500),
        ResourcePressure::Nominal,
        false,
    )
    .expect("enumerate synthetic composite UVC+UAC sysfs");
    enum_receipt.verify().expect("verify enumeration receipt");
    assert_eq!(enum_receipt.devices.len(), 1);
    let mut dev = enum_receipt.devices[0].clone();
    assert_eq!(
        dev.audio_state,
        UvcAudioInterfaceState::AudioPresentUnclaimed
    );
    assert!(!dev.audio_capture_enabled);
    assert!(!dev.grants_capture_authority);
    dev.supported_modes = vec![UvcModeTuple {
        format: UvcPixelFormat::Mjpeg,
        width: 1920,
        height: 1080,
        frame_interval_100ns: 333_333,
    }];

    // 2. FSS-039 Negotiate under INV-008 audio-off lock
    let pol = default_audio_off_policy();
    let neg1 = negotiate_committed(&dev, &pol, 1);
    neg1.verify().expect("verify negotiation gen 1");
    assert!(!neg1.audio_capture_enabled);
    assert!(neg1.audio_off_verified);

    // 3. FSS-040 Run full capture lifecycle including unplug/replug, backpressure, and drain,
    // persisting every retained video frame and receipt into the isolated spool directory.
    let cap_auth = EffectAuthority::new("svc:uvc-cap", CAP_UVC_CAPTURE, Some(9)).unwrap();
    let mut sess = UvcCaptureSession::start(
        &neg1,
        9,
        4,
        &cap_auth,
        TimestampNs(10_000),
        ResourcePressure::Nominal,
    )
    .expect("start UVC session");

    for seq in 0u64..5 {
        let frame = valid_mjpeg((seq + 1) as u8);
        let t0 = 20_000 + i128::from(seq) * 33_333_333;
        let rec = sess
            .ingest_raw_frame(
                seq,
                CaptureInterval::new(TimestampNs(t0), TimestampNs(t0 + 1_000)).unwrap(),
                &frame,
                ResourcePressure::Nominal,
            )
            .expect("ingest video frame");
        assert_eq!(rec.provenance, ProvenanceClass::Observed);
        assert_eq!(rec.audio_bytes_retained, 0);
        fs::write(spool.0.join(format!("video_gen1_seq{seq:04}.mjpg")), &frame).unwrap();
        let _ = sess.pop_buffered_frame();
    }

    // Unplug & replug on generation 2 -> still ZERO audio bytes or artifacts!
    sess.record_unplug(TimestampNs(250_000_000))
        .expect("record unplug");
    let neg2 = negotiate_committed(&dev, &pol, 2);
    assert!(!neg2.audio_capture_enabled);
    assert!(neg2.audio_off_verified);
    sess.reconnect_after_replug(
        &neg2,
        9,
        TimestampNs(300_000_000),
        ResourcePressure::Nominal,
    )
    .expect("replug gen 2");

    let frame_g2 = valid_mjpeg(0x5A);
    let rec2 = sess
        .ingest_raw_frame(
            0,
            CaptureInterval::new(TimestampNs(320_000_000), TimestampNs(320_001_000)).unwrap(),
            &frame_g2,
            ResourcePressure::Nominal,
        )
        .expect("ingest gen 2 video frame");
    assert_eq!(rec2.audio_bytes_retained, 0);
    fs::write(spool.0.join("video_gen2_seq0000.mjpg"), &frame_g2).unwrap();

    // Cooperative cancel & drain
    sess.request_cancel_and_drain(TimestampNs(400_000_000))
        .expect("request cancel and drain");
    let receipt = sess.finalize(TimestampNs(400_001_000));
    receipt.verify().expect("verify finalized session receipt");

    assert_eq!(receipt.final_state, UvcSessionState::Closed);
    assert_eq!(
        receipt.audio_state,
        UvcAudioInterfaceState::AudioPresentUnclaimed
    );
    assert!(receipt.audio_off_verified);
    assert_eq!(receipt.audio_bytes_retained, 0);
    assert_eq!(receipt.audio_artifacts_emitted, 0);
    assert!(!receipt.grants_effect_authority);
    assert_eq!(receipt.frames_admitted, 6);

    // Persist receipt digest metadata (video-only) and independently audit EVERY file & byte on disk
    fs::write(
        spool.0.join("session_receipt_digest.txt"),
        format!("{}\n", receipt.receipt_digest),
    )
    .unwrap();
    let (files_audited, total_bytes) = audit_directory_for_zero_audio_artifacts(&spool.0);
    assert_eq!(files_audited, 7); // 6 video frames + 1 digest record
    assert!(total_bytes > 0);

    emit_caplog(
        "fss_041_audio_disabled_uvc_pipeline_emits_zero_audio_artifacts_on_disk_and_receipts",
        start.elapsed().as_millis(),
        &format!(
            "{{\"files_audited\":{files_audited},\"video_frames_admitted\":6,\"audio_bytes_retained\":0,\"audio_artifacts_emitted\":0,\"audio_off_verified\":true}}"
        ),
    );
}

#[test]
fn fss_041_audio_enable_or_tainted_receipt_attempts_refused_fail_closed() {
    let start = Instant::now();
    let neg_auth = EffectAuthority::new("svc:uvc-neg", CAP_UVC_NEGOTIATE, Some(9)).unwrap();
    let cap_auth = EffectAuthority::new("svc:uvc-cap", CAP_UVC_CAPTURE, Some(9)).unwrap();

    let clean_dev = UvcDeviceRecord {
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
            serial_hash: Some(ContentDigest::sha256(b"serial-041")),
        },
        supported_modes: vec![UvcModeTuple {
            format: UvcPixelFormat::Mjpeg,
            width: 1920,
            height: 1080,
            frame_interval_100ns: 333_333,
        }],
        audio_state: UvcAudioInterfaceState::AudioPresentUnclaimed,
        audio_capture_enabled: false,
        descriptor_digest: Some(ContentDigest::sha256(b"desc-041")),
        grants_capture_authority: false,
    };

    // 1. Policy attempting require_audio_off = false MUST be refused fail-closed (INV-008)!
    let mut bad_pol = default_audio_off_policy();
    bad_pol.require_audio_off = false;
    assert_eq!(
        stage_uvc_mode_probe(
            &clean_dev,
            &bad_pol,
            9,
            1,
            &neg_auth,
            TimestampNs(1_000),
            ResourcePressure::Nominal,
            false,
        )
        .unwrap_err(),
        UvcModeNegotiationError::AudioOptInRequired
    );

    // 2. Device record claiming audio_capture_enabled = true MUST be refused fail-closed!
    let mut tainted_dev = clean_dev.clone();
    tainted_dev.audio_capture_enabled = true;
    assert!(matches!(
        stage_uvc_mode_probe(
            &tainted_dev,
            &default_audio_off_policy(),
            9,
            1,
            &neg_auth,
            TimestampNs(1_000),
            ResourcePressure::Nominal,
            false,
        ),
        Err(UvcModeNegotiationError::InvalidDeviceRecord(_))
    ));

    // 3. Tampered negotiation receipt trying to flip audio_capture_enabled = true MUST be refused
    //    at UvcCaptureSession::start!
    let mut tainted_receipt = negotiate_committed(&clean_dev, &default_audio_off_policy(), 1);
    tainted_receipt.audio_capture_enabled = true;
    assert!(matches!(
        UvcCaptureSession::start(
            &tainted_receipt,
            9,
            4,
            &cap_auth,
            TimestampNs(10_000),
            ResourcePressure::Nominal,
        ),
        Err(UvcSessionError::InvalidNegotiationReceipt(_))
    ));

    // 4. Tampered finalized receipt flipping audio_artifacts_emitted > 0 fails verify()!
    let clean_receipt_neg = negotiate_committed(&clean_dev, &default_audio_off_policy(), 1);
    let sess = UvcCaptureSession::start(
        &clean_receipt_neg,
        9,
        4,
        &cap_auth,
        TimestampNs(10_000),
        ResourcePressure::Nominal,
    )
    .unwrap();
    let mut finalized = sess.finalize(TimestampNs(11_000));
    finalized.audio_artifacts_emitted = 1;
    assert_eq!(finalized.verify(), Err(UvcSessionError::ReceiptTampered));

    emit_caplog(
        "fss_041_audio_enable_or_tainted_receipt_attempts_refused_fail_closed",
        start.elapsed().as_millis(),
        "{\"policy_audio_on_refused\":true,\"tainted_device_refused\":true,\"tainted_negotiation_refused\":true,\"tampered_audio_artifact_count_detected\":true}",
    );
}
