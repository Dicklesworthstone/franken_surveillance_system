#![forbid(unsafe_code)]
//! FSS-038 (`fss-x4a.10.1`): Pure-Rust UVC 1.5 binary descriptor parsing, Linux sysfs
//! `/sys/class/video4linux` device & mode-tuple enumeration, audio-off proof (`INV-008`),
//! serial-hash privacy, negative evidence (`INV-005`), and tamper-evident receipts.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{ContentDigest, ResourcePressure, TimestampNs};
use fss_reference::adapter_uvc::{
    CAP_UVC_ENUMERATE, UVC_ENUMERATION_RECEIPT_DOMAIN, UVC_GUID_NV12, UVC_GUID_YUY2,
    UvcAudioInterfaceState, UvcEnumerationError, UvcEnumerationOutcome, UvcModeTuple,
    UvcPixelFormat, adapter_identity, enumerate_sysfs_video4linux, parse_uvc_vs_descriptors,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

struct OwnedDir(PathBuf);
impl OwnedDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("fss-038-uvc-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for OwnedDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Builds authentic USB Video Class 1.5 CS_INTERFACE binary descriptors for MJPEG + YUY2 + NV12.
fn build_uvc_15_vs_descriptors() -> Vec<u8> {
    let mut out = Vec::new();
    // 1. VS_FORMAT_MJPEG (bLength=11, bDescriptorType=0x24, subtype=0x06)
    let fmt_mjpeg = [11, 0x24, 0x06, 1, 1, 1, 1, 0, 0, 0, 0];
    out.extend_from_slice(&fmt_mjpeg);
    // 2. VS_FRAME_MJPEG 1920x1080 with 2 discrete intervals: 30fps (333_333) & 15fps (666_666)
    let mut frame_1080 = vec![0_u8; 34]; // 26 + 2*4
    frame_1080[0] = 34;
    frame_1080[1] = 0x24;
    frame_1080[2] = 0x07;
    frame_1080[5..7].copy_from_slice(&1920_u16.to_le_bytes());
    frame_1080[7..9].copy_from_slice(&1080_u16.to_le_bytes());
    frame_1080[21..25].copy_from_slice(&333_333_u32.to_le_bytes());
    frame_1080[25] = 2; // 2 discrete intervals
    frame_1080[26..30].copy_from_slice(&333_333_u32.to_le_bytes());
    frame_1080[30..34].copy_from_slice(&666_666_u32.to_le_bytes());
    out.extend_from_slice(&frame_1080);

    // 3. VS_FORMAT_UNCOMPRESSED YUY2 (bLength=27, type=0x24, subtype=0x04)
    let mut fmt_yuy2 = vec![0_u8; 27];
    fmt_yuy2[0] = 27;
    fmt_yuy2[1] = 0x24;
    fmt_yuy2[2] = 0x04;
    fmt_yuy2[5..21].copy_from_slice(&UVC_GUID_YUY2);
    out.extend_from_slice(&fmt_yuy2);
    // 4. VS_FRAME_UNCOMPRESSED 640x480 continuous (bFrameIntervalType=0, default 333_333)
    let mut frame_vga = vec![0_u8; 26];
    frame_vga[0] = 26;
    frame_vga[1] = 0x24;
    frame_vga[2] = 0x05;
    frame_vga[5..7].copy_from_slice(&640_u16.to_le_bytes());
    frame_vga[7..9].copy_from_slice(&480_u16.to_le_bytes());
    frame_vga[21..25].copy_from_slice(&333_333_u32.to_le_bytes());
    frame_vga[25] = 0;
    out.extend_from_slice(&frame_vga);

    // 5. VS_FORMAT_UNCOMPRESSED NV12 + 1280x720 @ 30fps
    let mut fmt_nv12 = vec![0_u8; 27];
    fmt_nv12[0] = 27;
    fmt_nv12[1] = 0x24;
    fmt_nv12[2] = 0x04;
    fmt_nv12[5..21].copy_from_slice(&UVC_GUID_NV12);
    out.extend_from_slice(&fmt_nv12);
    let mut frame_720 = vec![0_u8; 30]; // 26 + 1*4
    frame_720[0] = 30;
    frame_720[1] = 0x24;
    frame_720[2] = 0x05;
    frame_720[5..7].copy_from_slice(&1280_u16.to_le_bytes());
    frame_720[7..9].copy_from_slice(&720_u16.to_le_bytes());
    frame_720[21..25].copy_from_slice(&333_333_u32.to_le_bytes());
    frame_720[25] = 1;
    frame_720[26..30].copy_from_slice(&333_333_u32.to_le_bytes());
    out.extend_from_slice(&frame_720);

    out
}

#[test]
fn fss_038_uvc_15_binary_descriptor_parser_and_malformed_refusals() {
    let start = Instant::now();
    assert!(adapter_identity().is_ok());

    let raw = build_uvc_15_vs_descriptors();
    let modes = parse_uvc_vs_descriptors(&raw).expect("parse authentic UVC 1.5 VS descriptors");
    assert_eq!(modes.len(), 4);
    assert!(modes.contains(&UvcModeTuple {
        format: UvcPixelFormat::Mjpeg,
        width: 1920,
        height: 1080,
        frame_interval_100ns: 333_333,
    }));
    assert!(modes.contains(&UvcModeTuple {
        format: UvcPixelFormat::Mjpeg,
        width: 1920,
        height: 1080,
        frame_interval_100ns: 666_666,
    }));
    assert!(modes.contains(&UvcModeTuple {
        format: UvcPixelFormat::Yuyv422,
        width: 640,
        height: 480,
        frame_interval_100ns: 333_333,
    }));
    assert!(modes.contains(&UvcModeTuple {
        format: UvcPixelFormat::Nv12,
        width: 1280,
        height: 720,
        frame_interval_100ns: 333_333,
    }));

    // Zero-length, truncated, and out-of-bounds descriptors fail closed!
    assert!(matches!(
        parse_uvc_vs_descriptors(&[0, 0x24, 0x06]),
        Err(UvcEnumerationError::MalformedDescriptor(_))
    ));
    assert!(matches!(
        parse_uvc_vs_descriptors(&[11, 0x24, 0x06, 1]),
        Err(UvcEnumerationError::MalformedDescriptor(_))
    ));
    let mut bad_dim = vec![0_u8; 26];
    bad_dim[0] = 26;
    bad_dim[1] = 0x24;
    bad_dim[2] = 0x07;
    let mut with_fmt = vec![11, 0x24, 0x06, 1, 1, 1, 1, 0, 0, 0, 0];
    with_fmt.extend_from_slice(&bad_dim); // width=0, height=0 -> invalid!
    assert!(matches!(
        parse_uvc_vs_descriptors(&with_fmt),
        Err(UvcEnumerationError::MalformedDescriptor(_))
    ));

    emit_caplog(
        "fss_038_uvc_15_binary_descriptor_parser_and_malformed_refusals",
        start.elapsed().as_millis(),
        "{\"parsed_modes\":4,\"malformed_descriptors_refused\":3}",
    );
}

#[test]
fn fss_038_sysfs_enumeration_audio_off_proof_serial_privacy_and_host_scan() {
    let start = Instant::now();
    let dir = OwnedDir::new("sysfs-fixture");
    let root = dir.path();

    // Build a realistic Linux `/sys/class/video4linux` tree:
    // - video0: Logitech C920-like composite UVC camera + sibling UAC audio interface (01)
    // - video1: metadata companion node (index = 1 -> MUST be skipped!)
    // - video2: non-UVC capture card (bInterfaceClass = ff -> MUST be skipped!)
    let usb_dev = root.join("usb_1_2");
    let v0_iface = usb_dev.join("1-2:1.0");
    let audio_iface = usb_dev.join("1-2:1.2");
    fs::create_dir_all(&v0_iface).unwrap();
    fs::create_dir_all(&audio_iface).unwrap();
    fs::write(usb_dev.join("idVendor"), "046d\n").unwrap();
    fs::write(usb_dev.join("idProduct"), "082d\n").unwrap();
    fs::write(usb_dev.join("bcdDevice"), "0011\n").unwrap();
    fs::write(usb_dev.join("busnum"), "1\n").unwrap();
    fs::write(usb_dev.join("devnum"), "4\n").unwrap();
    fs::write(usb_dev.join("manufacturer"), "Logitech\n").unwrap();
    fs::write(usb_dev.join("product"), "HD Pro Webcam C920\n").unwrap();
    fs::write(usb_dev.join("serial"), "RAW-PRIVATE-SERIAL-998877\n").unwrap();
    fs::write(v0_iface.join("bInterfaceClass"), "0e\n").unwrap();
    fs::write(
        v0_iface.join("uvc_vs_descriptors.bin"),
        build_uvc_15_vs_descriptors(),
    )
    .unwrap();
    fs::write(audio_iface.join("bInterfaceClass"), "01\n").unwrap(); // USB Audio Class!

    let v4l = root.join("video4linux");
    fs::create_dir_all(v4l.join("video0")).unwrap();
    fs::write(v4l.join("video0/name"), "HD Pro Webcam C920\n").unwrap();
    fs::write(v4l.join("video0/index"), "0\n").unwrap();
    std::os::unix::fs::symlink(&v0_iface, v4l.join("video0/device")).unwrap();

    // video1: metadata node (index = 1)
    fs::create_dir_all(v4l.join("video1")).unwrap();
    fs::write(v4l.join("video1/name"), "HD Pro Webcam C920 Metadata\n").unwrap();
    fs::write(v4l.join("video1/index"), "1\n").unwrap();
    std::os::unix::fs::symlink(&v0_iface, v4l.join("video1/device")).unwrap();

    // video2: non-UVC interface (bInterfaceClass = ff)
    let non_uvc = root.join("usb_non_uvc/1-3:1.0");
    fs::create_dir_all(&non_uvc).unwrap();
    fs::write(non_uvc.join("bInterfaceClass"), "ff\n").unwrap();
    fs::create_dir_all(v4l.join("video2")).unwrap();
    fs::write(v4l.join("video2/index"), "0\n").unwrap();
    std::os::unix::fs::symlink(&non_uvc, v4l.join("video2/device")).unwrap();

    let good_auth = EffectAuthority::new("svc:uvc-enum", CAP_UVC_ENUMERATE, Some(1)).unwrap();
    let bad_auth = EffectAuthority::new("svc:uvc-enum", "CAP-AGENT-QUERY-001", Some(1)).unwrap();

    // Unauthorized, cancelled, and critical pressure fail closed!
    assert!(matches!(
        enumerate_sysfs_video4linux(
            &v4l,
            1,
            &bad_auth,
            TimestampNs(10),
            ResourcePressure::Nominal,
            false
        ),
        Err(UvcEnumerationError::Unauthorized(_))
    ));
    assert!(matches!(
        enumerate_sysfs_video4linux(
            &v4l,
            1,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Nominal,
            true
        ),
        Err(UvcEnumerationError::Cancelled)
    ));
    assert!(matches!(
        enumerate_sysfs_video4linux(
            &v4l,
            1,
            &good_auth,
            TimestampNs(10),
            ResourcePressure::Critical,
            false
        ),
        Err(UvcEnumerationError::ResourcePressureRefused)
    ));

    let receipt = enumerate_sysfs_video4linux(
        &v4l,
        1,
        &good_auth,
        TimestampNs(100),
        ResourcePressure::Nominal,
        false,
    )
    .expect("enumerate fixture sysfs");

    assert_eq!(receipt.outcome, UvcEnumerationOutcome::DevicesEnumerated);
    assert_eq!(receipt.nodes_inspected, 3);
    assert_eq!(receipt.nodes_skipped_non_uvc_or_metadata, 2);
    assert_eq!(receipt.devices.len(), 1);
    let dev = &receipt.devices[0];
    assert_eq!(dev.hardware.usb_vid, 0x046d);
    assert_eq!(dev.hardware.usb_pid, 0x082d);
    assert_eq!(dev.hardware.bus_number, 1);
    assert_eq!(dev.hardware.device_address, 4);
    assert_eq!(dev.supported_modes.len(), 4);
    // Audio-off proof: sibling UAC detected as AudioPresentUnclaimed, audio_capture_enabled == false!
    assert_eq!(
        dev.audio_state,
        UvcAudioInterfaceState::AudioPresentUnclaimed
    );
    assert!(!dev.audio_capture_enabled);
    assert!(!dev.grants_capture_authority);
    assert!(receipt.audio_off_verified);
    assert!(!receipt.absence_certifiable);
    assert!(!receipt.grants_effect_authority);
    // Raw serial NEVER leaked, exact SHA-256 hash stored!
    assert_eq!(
        dev.hardware.serial_hash,
        Some(ContentDigest::sha256(b"RAW-PRIVATE-SERIAL-998877"))
    );
    assert!(!format!("{receipt:?}").contains("RAW-PRIVATE-SERIAL-998877"));
    assert!(receipt.verify().is_ok());

    // Tamper check!
    let mut bad = receipt.clone();
    bad.devices[0].audio_capture_enabled = true;
    assert_eq!(bad.verify(), Err(UvcEnumerationError::ReceiptTampered));

    // Read-only scan of actual host `/sys/class/video4linux` (clean negative evidence on headless Linux!)
    let host_receipt = enumerate_sysfs_video4linux(
        Path::new("/sys/class/video4linux"),
        1,
        &good_auth,
        TimestampNs(200),
        ResourcePressure::Nominal,
        false,
    )
    .expect("read-only host sysfs scan");
    assert!(host_receipt.verify().is_ok());
    assert!(host_receipt.audio_off_verified);
    assert!(!host_receipt.absence_certifiable);

    emit_caplog(
        "fss_038_sysfs_enumeration_audio_off_proof_serial_privacy_and_host_scan",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"fixture_devices\":{},\"skipped_nodes\":{},\"audio_off_verified\":true,\"host_devices_observed\":{},\"receipt_digest\":\"{}\"}}",
            UVC_ENUMERATION_RECEIPT_DOMAIN,
            receipt.devices.len(),
            receipt.nodes_skipped_non_uvc_or_metadata,
            host_receipt.devices.len(),
            receipt.receipt_digest
        ),
    );
}
