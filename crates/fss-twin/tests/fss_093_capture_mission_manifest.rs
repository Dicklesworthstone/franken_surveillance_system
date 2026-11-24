#![forbid(unsafe_code)]
//! FSS-093 (`fss-x4a.18.1`): Drone/manual capture mission manifest contract, hand-audited
//! canonical binary roundtrip, unknown-version refusal, privacy-exclusion enforcement,
//! measured scale anchor enforcement, and tombstoned supersession verification.

use std::time::Instant;

use fss_core::{ContentDigest, TimestampNs};
use fss_twin::capture_manifest::{
    CAPTURE_MISSION_MANIFEST_DOMAIN, CaptureManifestError, CaptureMissionManifest,
    CapturePlatformKind, CaptureSegmentPlan, CapturedMediaBinding, DraftCaptureManifestParams,
    ManifestLifecycleState, PrivacyExclusionZone, ScaleAnchorSpec,
};

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn sample_draft(with_scale_anchor: bool) -> CaptureMissionManifest {
    CaptureMissionManifest::draft(DraftCaptureManifestParams {
        manifest_id: "manifest:site-juniper-drone-001".to_owned(),
        manifest_generation: 1,
        site_id: "site:juniper-house".to_owned(),
        principal: "owner:property-admin".to_owned(),
        platform: CapturePlatformKind::ManualDroneFlight,
        owner_authorization_digest: ContentDigest::sha256(b"owner signed manual property capture"),
        privacy_exclusions: vec![PrivacyExclusionZone {
            zone_id: "excl:neighbor-west-lot".to_owned(),
            reason: "Adjacent neighbor residential lot".to_owned(),
            mask_required: true,
        }],
        scale_anchors: if with_scale_anchor {
            vec![ScaleAnchorSpec {
                anchor_id: "anchor:driveway-curb".to_owned(),
                label: "Tape-measured concrete driveway width".to_owned(),
                distance_mm: 5_400,
                uncertainty_mm: 15,
            }]
        } else {
            Vec::new()
        },
        segments: vec![
            CaptureSegmentPlan {
                segment_id: "seg:02-north-entry".to_owned(),
                zone_label: "north-entry".to_owned(),
                min_overlap_ppm: 750_000,
                min_keyframes: 12,
                min_elevation_mm: 1_500,
                max_elevation_mm: 12_000,
                camera_profile: "wide-24mm-manual-exposure".to_owned(),
            },
            CaptureSegmentPlan {
                segment_id: "seg:01-driveway-approach".to_owned(),
                zone_label: "driveway".to_owned(),
                min_overlap_ppm: 800_000,
                min_keyframes: 15,
                min_elevation_mm: 2_000,
                max_elevation_mm: 15_000,
                camera_profile: "wide-24mm-manual-exposure".to_owned(),
            },
        ],
        created_at: TimestampNs(1_000),
    })
    .expect("valid draft manifest")
}

#[test]
fn fss_093_canonical_binary_roundtrip_unknown_version_and_tamper_refusal() {
    let start = Instant::now();
    let draft = sample_draft(true);
    // Segments MUST be canonically sorted regardless of insertion order!
    assert_eq!(draft.segments[0].segment_id, "seg:01-driveway-approach");
    assert_eq!(draft.segments[1].segment_id, "seg:02-north-entry");
    assert!(!draft.grants_flight_control_authority);
    assert!(!draft.certifies_coverage);
    assert!(draft.verify().is_ok());

    let sealed = draft
        .seal_for_acquisition(TimestampNs(2_000))
        .expect("seal with measured scale anchor");
    let completed = sealed
        .record_completion(
            vec![
                CapturedMediaBinding {
                    segment_id: "seg:01-driveway-approach".to_owned(),
                    media_root_digest: ContentDigest::sha256(b"import-root-driveway"),
                    frame_count: 24,
                    captured_start_ns: TimestampNs(2_100),
                    captured_end_ns: TimestampNs(2_500),
                    privacy_masks_applied: true,
                },
                CapturedMediaBinding {
                    segment_id: "seg:02-north-entry".to_owned(),
                    media_root_digest: ContentDigest::sha256(b"import-root-north"),
                    frame_count: 18,
                    captured_start_ns: TimestampNs(2_600),
                    captured_end_ns: TimestampNs(2_900),
                    privacy_masks_applied: true,
                },
            ],
            TimestampNs(3_000),
        )
        .expect("complete with masked media bindings");

    let wire = completed
        .to_canonical_bytes()
        .expect("encode canonical bytes");
    let decoded =
        CaptureMissionManifest::from_canonical_bytes(&wire).expect("decode canonical bytes");
    assert_eq!(decoded, completed);

    // Unknown future format version (v2) MUST fail closed!
    let mut future_ver = wire.clone();
    future_ver[8..10].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        CaptureMissionManifest::from_canonical_bytes(&future_ver),
        Err(CaptureManifestError::UnsupportedVersion(2))
    );

    // Trailing byte appended MUST fail closed!
    let mut trailing = wire.clone();
    trailing.push(0x00);
    assert!(matches!(
        CaptureMissionManifest::from_canonical_bytes(&trailing),
        Err(CaptureManifestError::InvalidWireFormat(_))
    ));

    // Single-bit payload flip MUST fail closed with DigestTampered!
    let mut corrupted = wire;
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0x01;
    assert_eq!(
        CaptureMissionManifest::from_canonical_bytes(&corrupted),
        Err(CaptureManifestError::DigestTampered)
    );

    emit_caplog(
        "fss_093_canonical_binary_roundtrip_unknown_version_and_tamper_refusal",
        start.elapsed().as_millis(),
        &format!(
            "{{\"domain\":\"{}\",\"wire_bytes\":{},\"unknown_version_refused\":true,\"trailing_byte_refused\":true,\"manifest_digest\":\"{}\"}}",
            CAPTURE_MISSION_MANIFEST_DOMAIN,
            completed.to_canonical_bytes().unwrap().len(),
            completed.manifest_digest
        ),
    );
}

#[test]
fn fss_093_scale_anchor_privacy_mask_and_tombstone_lifecycle_enforcement() {
    let start = Instant::now();

    // 1. Missing measured scale anchor blocks sealing (INV-019)!
    let no_scale = sample_draft(false);
    assert_eq!(
        no_scale.seal_for_acquisition(TimestampNs(2_000)),
        Err(CaptureManifestError::MissingScaleAnchor)
    );

    // 2. Completion WITHOUT privacy_masks_applied=true fails closed when exclusions exist (INV-054)!
    let sealed = sample_draft(true)
        .seal_for_acquisition(TimestampNs(2_000))
        .unwrap();
    assert!(matches!(
        sealed.record_completion(
            vec![CapturedMediaBinding {
                segment_id: "seg:01-driveway-approach".to_owned(),
                media_root_digest: ContentDigest::sha256(b"unmasked-import"),
                frame_count: 20,
                captured_start_ns: TimestampNs(2_100),
                captured_end_ns: TimestampNs(2_200),
                privacy_masks_applied: false,
            }],
            TimestampNs(2_500),
        ),
        Err(CaptureManifestError::PrivacyConstraintViolation(_))
    ));

    // 3. Undeclared segment_id or insufficient keyframes fails closed!
    assert!(matches!(
        sealed.record_completion(
            vec![CapturedMediaBinding {
                segment_id: "seg:99-undeclared".to_owned(),
                media_root_digest: ContentDigest::sha256(b"bad-seg"),
                frame_count: 20,
                captured_start_ns: TimestampNs(2_100),
                captured_end_ns: TimestampNs(2_200),
                privacy_masks_applied: true,
            }],
            TimestampNs(2_500),
        ),
        Err(CaptureManifestError::InvalidMediaBinding(_))
    ));
    assert!(matches!(
        sealed.record_completion(
            vec![CapturedMediaBinding {
                segment_id: "seg:01-driveway-approach".to_owned(),
                media_root_digest: ContentDigest::sha256(b"too-few"),
                frame_count: 2, // < min_keyframes (15)
                captured_start_ns: TimestampNs(2_100),
                captured_end_ns: TimestampNs(2_200),
                privacy_masks_applied: true,
            }],
            TimestampNs(2_500),
        ),
        Err(CaptureManifestError::InvalidMediaBinding(_))
    ));

    // 4. Superseded and tombstoned manifests retain stable IDs and roundtrip cleanly!
    let replacement_digest = ContentDigest::sha256(b"gen-2-manifest");
    let superseded = sealed
        .supersede(replacement_digest, TimestampNs(4_000))
        .expect("supersede manifest");
    assert_eq!(
        superseded.lifecycle,
        ManifestLifecycleState::Superseded {
            replaced_by: replacement_digest
        }
    );
    let sup_wire = superseded.to_canonical_bytes().unwrap();
    assert_eq!(
        CaptureMissionManifest::from_canonical_bytes(&sup_wire).unwrap(),
        superseded
    );
    assert!(
        superseded
            .supersede(ContentDigest::sha256(b"gen-3"), TimestampNs(5_000))
            .is_err()
    );

    let tomb = sealed
        .tombstone("weather cancelled flight", TimestampNs(4_000))
        .expect("tombstone manifest");
    let tomb_wire = tomb.to_canonical_bytes().unwrap();
    assert_eq!(
        CaptureMissionManifest::from_canonical_bytes(&tomb_wire).unwrap(),
        tomb
    );

    emit_caplog(
        "fss_093_scale_anchor_privacy_mask_and_tombstone_lifecycle_enforcement",
        start.elapsed().as_millis(),
        "{\"scale_anchor_enforced\":true,\"privacy_mask_enforced\":true,\"superseded_and_tombstoned_roundtripped\":true}",
    );
}
