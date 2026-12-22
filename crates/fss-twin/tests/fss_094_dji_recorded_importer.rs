#![forbid(unsafe_code)]
//! FSS-094 (`fss-x4a.22.1`): Recorded DJI media/SRT telemetry importer contract, GPS privacy
//! redaction (`INV-054`), `FrameCnt` discontinuity gap witnesses, corrupt-block preservation,
//! manifest binding, and anti-SDK / anti-authority enforcement.

use std::time::Instant;

use fss_core::effect::EffectAuthority;
use fss_core::{ContentDigest, ResourcePressure, TimestampNs};
use fss_twin::capture_manifest::{
    CaptureManifestError, CaptureMissionManifest, CapturePlatformKind, CaptureSegmentPlan,
    DraftCaptureManifestParams, ScaleAnchorSpec,
};
use fss_twin::dji_importer::{
    CAP_DJI_RECORDED_IMPORT, DJI_RECORDED_IMPORT_DOMAIN, DjiDeviceTuple, DjiImportError,
    DjiImportOutcome, GpsDisclosurePolicy, ImportDjiRecordingParams, import_dji_recording,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn sealed_manifest() -> Result<CaptureMissionManifest, CaptureManifestError> {
    CaptureMissionManifest::draft(DraftCaptureManifestParams {
        manifest_id: "manifest:dji-flip-001".to_owned(),
        manifest_generation: 1,
        site_id: "site:juniper".to_owned(),
        principal: "owner:operator".to_owned(),
        platform: CapturePlatformKind::ManualDroneFlight,
        owner_authorization_digest: ContentDigest::sha256(b"owner flight authorization"),
        privacy_exclusions: Vec::new(),
        scale_anchors: vec![ScaleAnchorSpec {
            anchor_id: "anchor:pad".to_owned(),
            label: "Landing pad width".to_owned(),
            distance_mm: 1_000,
            uncertainty_mm: 5,
        }],
        segments: vec![CaptureSegmentPlan {
            segment_id: "seg:01-perimeter".to_owned(),
            zone_label: "perimeter".to_owned(),
            min_overlap_ppm: 750_000,
            min_keyframes: 3,
            min_elevation_mm: 1_500,
            max_elevation_mm: 15_000,
            camera_profile: "dji-flip-wide-24mm".to_owned(),
        }],
        created_at: TimestampNs(1_000),
    })?
    .seal_for_acquisition(TimestampNs(2_000))
}

const SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT: &str = "\
1
00:00:00,000 --> 00:00:00,033
<font size=\"28\">FrameCnt: 1, DiffTime: 33ms
2026-08-31 14:22:01.100
[iso: 100] [focal_len: 24.00] [latitude: 37.421999] [longitude: -122.084057] [rel_alt: 12.400 abs_alt: 45.200] [gb_yaw: -45.2 gb_pitch: -30.0 gb_roll: 0.5]</font>

2
00:00:00,033 --> 00:00:00,066
<font size=\"28\">FrameCnt: 2, DiffTime: 33ms
2026-08-31 14:22:01.133
[iso: 100] [focal_len: 24.00] [latitude: 37.422009] [longitude: -122.084047] [rel_alt: 12.500 abs_alt: 45.300] [gb_yaw: -45.0 gb_pitch: -30.0 gb_roll: 0.0]</font>

NOT_A_VALID_SRT_BLOCK
garbage-bytes-here

4
00:00:00,132 --> 00:00:00,165
<font size=\"28\">FrameCnt: 5, DiffTime: 33ms
2026-08-31 14:22:01.232
[iso: 200] [focal_len: 24.00] [latitude: 37.422019] [longitude: -122.084037] [rel_alt: 13.000 abs_alt: 45.800] [gb_yaw: -44.5 gb_pitch: -29.5 gb_roll: 0.0]</font>
";

#[test]
fn fss_094_dji_srt_import_gps_redaction_gap_witnesses_and_fixed_point_precision()
-> Result<(), CaptureManifestError> {
    let start = Instant::now();
    let manifest = sealed_manifest()?;
    let auth = EffectAuthority::new("owner:operator", CAP_DJI_RECORDED_IMPORT, Some(1)).unwrap();
    let tuple = DjiDeviceTuple {
        model_name: "DJI Flip".to_owned(),
        firmware_version: "01.00.0400".to_owned(),
        container_codec: "mp4/h265".to_owned(),
    };

    // 1. Default RedactedToLocalRelative omits raw WGS-84 GPS coordinates and absolute altitude!
    let rec = import_dji_recording(
        &ImportDjiRecordingParams {
            manifest: &manifest,
            segment_id: "seg:01-perimeter",
            device_tuple: tuple.clone(),
            media_content_digest: ContentDigest::sha256(b"recorded-dji-clip-bytes"),
            media_byte_len: 12_345_678,
            srt_bytes: SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT.as_bytes(),
            gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
            now: TimestampNs(5_000),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &auth,
    )
    .expect("import DJI recording with gap and corrupt block");

    assert_eq!(
        rec.outcome,
        DjiImportOutcome::ImportedWithGapsOrCorruptBlocks
    );
    assert_eq!(rec.valid_frame_count, 3);
    assert_eq!(rec.corrupt_blocks_skipped, 1);
    assert_eq!(rec.gaps.len(), 1);
    assert_eq!(rec.gaps[0].after_frame_cnt, 2);
    assert_eq!(rec.gaps[0].before_frame_cnt, 5);
    assert_eq!(rec.gaps[0].missing_frames, 2);
    assert_eq!(rec.clock_basis, "device_declared_unverified");
    assert!(!rec.live_sdk_supported);
    assert!(!rec.grants_flight_control_authority);
    assert!(!rec.grants_effect_authority);
    assert!(rec.origin_gps_hash.is_some());

    // Exact fixed-point values + GPS redaction verified!
    assert_eq!(rec.frames[0].rel_alt_mm, Some(12_400));
    assert_eq!(rec.frames[0].gimbal_yaw_mdeg, Some(-45_200));
    assert_eq!(rec.frames[0].gimbal_pitch_mdeg, Some(-30_000));
    assert_eq!(rec.frames[0].gimbal_roll_mdeg, Some(500));
    assert_eq!(rec.frames[0].focal_len_centimm, Some(2_400));
    assert_eq!(rec.frames[0].raw_latitude_udeg, None);
    assert_eq!(rec.frames[0].raw_longitude_udeg, None);
    assert_eq!(rec.frames[0].abs_alt_mm, None);
    assert_eq!(rec.frames[0].local_north_mm, Some(0));
    assert_eq!(rec.frames[1].local_north_mm, Some(10 * 111)); // +10 udeg north!
    assert!(!format!("{rec:?}").contains("37421999"));
    assert!(rec.verify().is_ok());

    // Tamper check!
    let mut tampered = rec.clone();
    tampered.live_sdk_supported = true;
    assert_eq!(tampered.verify(), Err(DjiImportError::ReceiptTampered));

    // 2. Explicit OwnerApprovedAbsolute preserves exact microdegree WGS-84 coordinates!
    let abs_rec = import_dji_recording(
        &ImportDjiRecordingParams {
            manifest: &manifest,
            segment_id: "seg:01-perimeter",
            device_tuple: tuple,
            media_content_digest: ContentDigest::sha256(b"recorded-dji-clip-bytes"),
            media_byte_len: 12_345_678,
            srt_bytes: SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT.as_bytes(),
            gps_policy: GpsDisclosurePolicy::OwnerApprovedAbsolute,
            now: TimestampNs(6_000),
            pressure: ResourcePressure::Nominal,
            cancelled: false,
        },
        &auth,
    )
    .expect("import with owner-approved absolute GPS");
    assert_eq!(abs_rec.frames[0].raw_latitude_udeg, Some(37_421_999));
    assert_eq!(abs_rec.frames[0].raw_longitude_udeg, Some(-122_084_057));
    assert_eq!(abs_rec.frames[0].abs_alt_mm, Some(45_200));
    assert!(abs_rec.verify().is_ok());

    emit_caplog(
        "fss_094_dji_srt_import_gps_redaction_gap_witnesses_and_fixed_point_precision",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"valid_frames\":3,\"corrupt_blocks_skipped\":1,\"gaps_recorded\":1,\"gps_redacted_by_default\":true,\"receipt_digest\":\"{}\"}}",
            DJI_RECORDED_IMPORT_DOMAIN, rec.receipt_digest
        ),
    );
    Ok(())
}

#[test]
fn fss_094_authority_manifest_scope_cancellation_and_pressure_fail_closed()
-> Result<(), CaptureManifestError> {
    let start = Instant::now();
    let manifest = sealed_manifest()?;
    let good_auth =
        EffectAuthority::new("owner:operator", CAP_DJI_RECORDED_IMPORT, Some(1)).unwrap();
    let bad_auth = EffectAuthority::new("owner:operator", "CAP-AGENT-QUERY-001", Some(1)).unwrap();
    let tuple = DjiDeviceTuple {
        model_name: "DJI Flip".to_owned(),
        firmware_version: "01.00.0400".to_owned(),
        container_codec: "mp4/h265".to_owned(),
    };
    let media_digest = ContentDigest::sha256(b"clip");

    // Unauthorized capability refused!
    assert!(matches!(
        import_dji_recording(
            &ImportDjiRecordingParams {
                manifest: &manifest,
                segment_id: "seg:01-perimeter",
                device_tuple: tuple.clone(),
                media_content_digest: media_digest,
                media_byte_len: 100,
                srt_bytes: SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT.as_bytes(),
                gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
                now: TimestampNs(10),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &bad_auth,
        ),
        Err(DjiImportError::Unauthorized(_))
    ));

    // Undeclared segment refused!
    assert!(matches!(
        import_dji_recording(
            &ImportDjiRecordingParams {
                manifest: &manifest,
                segment_id: "seg:99-unknown",
                device_tuple: tuple.clone(),
                media_content_digest: media_digest,
                media_byte_len: 100,
                srt_bytes: SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT.as_bytes(),
                gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
                now: TimestampNs(10),
                pressure: ResourcePressure::Nominal,
                cancelled: false,
            },
            &good_auth,
        ),
        Err(DjiImportError::ManifestScopeMismatch(_))
    ));

    // Cancelled & Critical pressure refused!
    assert_eq!(
        import_dji_recording(
            &ImportDjiRecordingParams {
                manifest: &manifest,
                segment_id: "seg:01-perimeter",
                device_tuple: tuple.clone(),
                media_content_digest: media_digest,
                media_byte_len: 100,
                srt_bytes: SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT.as_bytes(),
                gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
                now: TimestampNs(10),
                pressure: ResourcePressure::Nominal,
                cancelled: true,
            },
            &good_auth,
        ),
        Err(DjiImportError::Cancelled)
    );
    assert_eq!(
        import_dji_recording(
            &ImportDjiRecordingParams {
                manifest: &manifest,
                segment_id: "seg:01-perimeter",
                device_tuple: tuple,
                media_content_digest: media_digest,
                media_byte_len: 100,
                srt_bytes: SAMPLE_DJI_SRT_WITH_GAP_AND_CORRUPT.as_bytes(),
                gps_policy: GpsDisclosurePolicy::RedactedToLocalRelative,
                now: TimestampNs(10),
                pressure: ResourcePressure::Critical,
                cancelled: false,
            },
            &good_auth,
        ),
        Err(DjiImportError::ResourcePressureRefused)
    );

    emit_caplog(
        "fss_094_authority_manifest_scope_cancellation_and_pressure_fail_closed",
        start.elapsed().as_millis(),
        "{\"unauthorized_refused\":true,\"undeclared_segment_refused\":true,\"cancelled_refused\":true,\"critical_pressure_refused\":true}",
    );
    Ok(())
}
