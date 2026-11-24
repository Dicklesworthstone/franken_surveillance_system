#![forbid(unsafe_code)]
//! Deterministic contract, refusal, non-degradation, PAN/secret hygiene, and
//! defense-in-depth decode-mask suite for `VIT-011` (`fss-vit-je36t.11`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use fss_core::ContentDigest;
use fss_reference::site::payment_zone::{
    PAYMENT_ZONE_ATTESTATION_SCHEMA, PaymentSurfaceKind, PaymentZoneAttestation, PaymentZoneError,
    SourceMaskMechanism, SurfacePaymentAttestation, apply_payment_decode_masks_luma8,
    apply_payment_decode_masks_rgb8, evaluate_site_payment_admission,
    parse_payment_zone_attestations, project_payment_mask_to_pixels, source_requires_payment_floor,
    verify_source_payment_admission,
};
use fss_reference::site::{
    NetworkRoute, PaymentMask, SiteManifest, SiteSource, SiteZone, SourceKind, StreamRole,
};

type Test = Result<(), Box<dyn std::error::Error>>;

const BASE_NOW_NS: u64 = 1_760_000_000_000_000_000;
const VALID_FROM_NS: u64 = 1_759_900_000_000_000_000;
const EXPIRES_NS: u64 = 1_760_500_000_000_000_000;

fn emit_caplog(step: &str, expected: &str, observed: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":0,\"expected\":{expected},\"observed\":{observed}}}"
    );
}

fn fixture_manifest() -> Result<SiteManifest, Box<dyn std::error::Error>> {
    let manifest = SiteManifest {
        site_id: "site:rustys-upper-state".to_owned(),
        generation: 3,
        network_route: NetworkRoute::Vpn,
        sources: vec![
            SiteSource {
                source_id: "cam:register-01".to_owned(),
                generation: 2,
                kind: SourceKind::Rtsp,
                peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 44, 0, 11)), 554),
                authority: "10.44.0.11:554".to_owned(),
                presentation: Some("/h264Preview_01_main".to_owned()),
                control_root: Some("/h264Preview_01_main".to_owned()),
                onvif_service_path: None,
                unifi_camera_id: None,
                stream_role: StreamRole::Main,
                authentication: None,
                retention_class: "site-policy:register-14d".to_owned(),
                rights_verdict_ref: "fldt:verdict:rustys-register-01".to_owned(),
                zones: vec![SiteZone {
                    zone_id: "zone:pos-terminal-1".to_owned(),
                    kind: "payment_terminal".to_owned(),
                    vertices: vec![[100_000, 100_000], [500_000, 100_000], [500_000, 500_000]],
                }],
                payment_masks: vec![PaymentMask {
                    x: 100_000,
                    y: 200_000,
                    width: 400_000,
                    height: 300_000,
                }],
                max_connections: 1,
                owner_authorized: true,
                plaintext: true,
                retain_originals: true,
            },
            SiteSource {
                source_id: "cam:dining-02".to_owned(),
                generation: 1,
                kind: SourceKind::Rtsp,
                peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 44, 0, 12)), 554),
                authority: "10.44.0.12:554".to_owned(),
                presentation: Some("/h264Preview_02_main".to_owned()),
                control_root: Some("/h264Preview_02_main".to_owned()),
                onvif_service_path: None,
                unifi_camera_id: None,
                stream_role: StreamRole::Main,
                authentication: None,
                retention_class: "site-policy:dining-7d".to_owned(),
                rights_verdict_ref: "fldt:verdict:rustys-dining-02".to_owned(),
                zones: vec![SiteZone {
                    zone_id: "zone:dining-queue".to_owned(),
                    kind: "queue".to_owned(),
                    vertices: vec![[50_000, 50_000], [900_000, 50_000], [900_000, 900_000]],
                }],
                payment_masks: Vec::new(),
                max_connections: 1,
                owner_authorized: true,
                plaintext: true,
                retain_originals: true,
            },
        ],
    };
    manifest.validate()?;
    Ok(manifest)
}

fn full_attestation(
    manifest: &SiteManifest,
) -> Result<PaymentZoneAttestation, Box<dyn std::error::Error>> {
    let source = &manifest.sources[0];
    let surfaces = PaymentSurfaceKind::ALL
        .iter()
        .enumerate()
        .map(|(i, &surface)| SurfacePaymentAttestation {
            surface,
            mechanism: if i % 2 == 0 {
                SourceMaskMechanism::CameraPermanentMask
            } else {
                SourceMaskMechanism::RecorderPermanentMask
            },
            probe_snapshot_digest: ContentDigest::sha256(
                format!("approved-probe-snapshot:{}", surface.as_str()).as_bytes(),
            ),
            card_text_check_passed: true,
            card_text_height_tenths_mm: 35,
            checked_at_unix_ns: VALID_FROM_NS + 1_000,
        })
        .collect();
    Ok(PaymentZoneAttestation {
        site_id: manifest.site_id.clone(),
        source_id: source.source_id.clone(),
        manifest_digest: manifest.digest()?,
        source_generation: source.generation,
        peer: source.peer,
        authority: source.authority.clone(),
        presentation: source.presentation.clone(),
        fldt_permit_id: "fldt:payment-permit:rustys-reg01-v1".to_owned(),
        attester_principal: "installer:alice-on-site".to_owned(),
        attested_at_unix_ns: VALID_FROM_NS,
        expires_at_unix_ns: EXPIRES_NS,
        surfaces,
    })
}

fn attestation_json(att: &PaymentZoneAttestation) -> String {
    let surfaces_json: Vec<String> = att
        .surfaces
        .iter()
        .map(|s| {
            format!(
                concat!(
                    "{{\"surface\":\"{}\",\"mechanism\":\"{}\",",
                    "\"probe_snapshot_digest\":\"{}\",\"card_text_check_passed\":{},",
                    "\"card_text_height_tenths_mm\":{},\"checked_at_unix_ns\":{}}}"
                ),
                s.surface.as_str(),
                s.mechanism.as_str(),
                s.probe_snapshot_digest.to_text(),
                s.card_text_check_passed,
                s.card_text_height_tenths_mm,
                s.checked_at_unix_ns,
            )
        })
        .collect();
    let pres = match &att.presentation {
        Some(p) => format!("\"{p}\""),
        None => "null".to_owned(),
    };
    format!(
        concat!(
            "[{{\"schema\":\"{}\",\"site_id\":\"{}\",\"source_id\":\"{}\",",
            "\"manifest_digest\":\"{}\",\"source_generation\":{},\"peer\":\"{}\",",
            "\"authority\":\"{}\",\"presentation\":{},\"fldt_permit_id\":\"{}\",",
            "\"attester_principal\":\"{}\",\"attested_at_unix_ns\":{},",
            "\"expires_at_unix_ns\":{},\"surfaces\":[{}]}}]"
        ),
        PAYMENT_ZONE_ATTESTATION_SCHEMA,
        att.site_id,
        att.source_id,
        att.manifest_digest.to_text(),
        att.source_generation,
        att.peer,
        att.authority,
        pres,
        att.fldt_permit_id,
        att.attester_principal,
        att.attested_at_unix_ns,
        att.expires_at_unix_ns,
        surfaces_json.join(","),
    )
}

#[test]
fn vit011_complete_six_surface_attestation_and_json_roundtrip_admits_site() -> Test {
    let manifest = fixture_manifest()?;
    assert!(source_requires_payment_floor(&manifest.sources[0]));
    assert!(!source_requires_payment_floor(&manifest.sources[1]));

    let att = full_attestation(&manifest)?;
    let raw = attestation_json(&att);
    let parsed = parse_payment_zone_attestations(raw.as_bytes())?;
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].digest()?, att.digest()?);

    // Order-independent digest check across reversed surface ordering.
    let mut rev_att = att.clone();
    rev_att.surfaces.reverse();
    assert_eq!(rev_att.digest()?, att.digest()?);

    let report = evaluate_site_payment_admission(&manifest, &parsed, BASE_NOW_NS, None)
        .map_err(|(_, e)| e)?;
    assert_eq!(report.admitted_sources.len(), 2);
    assert!(report.admitted_sources[0].payment_floor_required);
    assert_eq!(
        report.admitted_sources[0].attestation_digest,
        Some(att.digest()?)
    );
    assert_eq!(report.admitted_sources[0].decode_mask_count, 1);
    assert!(!report.admitted_sources[1].payment_floor_required);
    assert!(report.admitted_sources[1].attestation_digest.is_none());
    assert!(!report.grants_capture_authority);
    assert!(!report.decode_masks_satisfy_floor);

    let summary = format!(
        "{{\"admitted\":{},\"surfaces\":6,\"decision_digest\":\"{}\"}}",
        report.admitted_sources.len(),
        report.decision_digest
    );
    emit_caplog(
        "vit011_complete_six_surface_attestation_and_json_roundtrip_admits_site",
        &summary,
        &summary,
    );
    Ok(())
}

#[test]
fn vit011_missing_even_one_surface_or_ui_overlay_or_failed_optical_check_refuses_naming_surface()
-> Test {
    let manifest = fixture_manifest()?;
    let source = &manifest.sources[0];

    // Removing ANY ONE of the 6 surfaces must fail naming that exact surface.
    for surface in PaymentSurfaceKind::ALL {
        let mut att = full_attestation(&manifest)?;
        att.surfaces.retain(|s| s.surface != surface);
        let err = verify_source_payment_admission(&manifest, source, Some(&att), BASE_NOW_NS)
            .expect_err("missing surface must be refused");
        assert_eq!(err, PaymentZoneError::MissingSurface(surface));
        assert_eq!(err.surface(), Some(surface));
        assert!(err.to_string().contains(surface.as_str()));
    }

    // Setting ANY surface to ui_overlay_only must fail closed naming that exact surface.
    for surface in PaymentSurfaceKind::ALL {
        let mut att = full_attestation(&manifest)?;
        att.surfaces
            .iter_mut()
            .find(|s| s.surface == surface)
            .expect("surface present")
            .mechanism = SourceMaskMechanism::UiOverlayOnly;
        let err = verify_source_payment_admission(&manifest, source, Some(&att), BASE_NOW_NS)
            .expect_err("ui_overlay_only must be refused");
        assert_eq!(err, PaymentZoneError::UiOverlayOnlyRefused(surface));
        assert!(err.to_string().contains(surface.as_str()));
    }

    // Failing card-sized-text optical check on ANY surface must fail closed naming that surface.
    let mut att_opt = full_attestation(&manifest)?;
    att_opt.surfaces[3].card_text_check_passed = false;
    let err_opt = verify_source_payment_admission(&manifest, source, Some(&att_opt), BASE_NOW_NS)
        .expect_err("failed optical check must be refused");
    assert_eq!(
        err_opt,
        PaymentZoneError::OpticalCheckFailed(PaymentSurfaceKind::RecorderExport)
    );
    assert!(err_opt.to_string().contains("recorder_export"));

    emit_caplog(
        "vit011_missing_even_one_surface_or_ui_overlay_or_failed_optical_check_refuses_naming_surface",
        "{\"missing_surface_refusals\":6,\"ui_overlay_refusals\":6,\"optical_refusal\":true}",
        "{\"missing_surface_refusals\":6,\"ui_overlay_refusals\":6,\"optical_refusal\":true}",
    );
    Ok(())
}

#[test]
fn vit011_missing_stale_expired_or_route_mismatched_refused_even_with_valid_decode_mask() -> Test {
    let manifest = fixture_manifest()?;
    let source = &manifest.sources[0];
    // Confirm the manifest-declared decode mask is present and valid!
    assert_eq!(source.payment_masks.len(), 1);
    let _ = project_payment_mask_to_pixels(&source.payment_masks[0], 1920, 1080)?;

    // 1. Missing attestation refused (NEVER degraded to decode mask alone!).
    assert_eq!(
        verify_source_payment_admission(&manifest, source, None, BASE_NOW_NS),
        Err(PaymentZoneError::MissingAttestation)
    );

    // 2. Expired attestation refused.
    let att_exp = full_attestation(&manifest)?;
    assert_eq!(
        verify_source_payment_admission(&manifest, source, Some(&att_exp), EXPIRES_NS),
        Err(PaymentZoneError::Expired)
    );

    // 3. Not-yet-valid attestation refused.
    assert_eq!(
        verify_source_payment_admission(&manifest, source, Some(&att_exp), VALID_FROM_NS - 1),
        Err(PaymentZoneError::NotYetValid)
    );

    // 4. Stale source generation refused.
    let mut att_gen = full_attestation(&manifest)?;
    att_gen.source_generation = 1;
    assert_eq!(
        verify_source_payment_admission(&manifest, source, Some(&att_gen), BASE_NOW_NS),
        Err(PaymentZoneError::StaleGeneration)
    );

    // 5. Route mismatch (different RTSP presentation path) refused.
    let mut att_route = full_attestation(&manifest)?;
    att_route.presentation = Some("/h264Preview_01_sub".to_owned());
    assert_eq!(
        verify_source_payment_admission(&manifest, source, Some(&att_route), BASE_NOW_NS),
        Err(PaymentZoneError::RouteMismatch)
    );

    // 6. Stale manifest digest refused.
    let mut att_stale = full_attestation(&manifest)?;
    att_stale.manifest_digest = ContentDigest::sha256(b"older-manifest-generation");
    assert_eq!(
        verify_source_payment_admission(&manifest, source, Some(&att_stale), BASE_NOW_NS),
        Err(PaymentZoneError::StaleManifest)
    );

    emit_caplog(
        "vit011_missing_stale_expired_or_route_mismatched_refused_even_with_valid_decode_mask",
        "{\"non_degradation_cases_refused\":6}",
        "{\"non_degradation_cases_refused\":6}",
    );
    Ok(())
}

#[test]
fn vit011_duplicate_malformed_pan_and_credential_hygiene_fail_closed() -> Test {
    let manifest = fixture_manifest()?;
    let att = full_attestation(&manifest)?;

    // 1. Duplicate attestation for the same source refused.
    let dup =
        evaluate_site_payment_admission(&manifest, &[att.clone(), att.clone()], BASE_NOW_NS, None);
    assert_eq!(dup, Err((None, PaymentZoneError::DuplicateAttestation)));

    // 2. Duplicate surface inside one attestation refused.
    let mut dup_surf = att.clone();
    dup_surf.surfaces[1].surface = PaymentSurfaceKind::MainStream;
    assert_eq!(
        dup_surf.validate(),
        Err(PaymentZoneError::DuplicateSurface(
            PaymentSurfaceKind::MainStream
        ))
    );

    // 3. Raw Luhn-valid test PAN (4111-1111-1111-1111) rejected without echoing PAN in Display.
    let mut pan_att = att.clone();
    pan_att.fldt_permit_id = "permit-4111-1111-1111-1111".to_owned();
    let err_pan = pan_att.validate().expect_err("PAN must be rejected");
    assert_eq!(err_pan, PaymentZoneError::SensitiveDataRejected);
    assert!(!err_pan.to_string().contains("4111"));

    // 4. Stream URI with credentials rejected without echoing credentials in Display.
    let mut cred_att = att.clone();
    cred_att.presentation = Some("/rtsp://admin:supersecret@10.0.0.1/stream".to_owned());
    let err_cred = cred_att
        .validate()
        .expect_err("credential URI must be rejected");
    assert_eq!(err_cred, PaymentZoneError::SensitiveDataRejected);
    assert!(!err_cred.to_string().contains("supersecret"));

    // 5. Unknown JSON field rejected strictly.
    let bad_json = attestation_json(&att).replace(
        "\"surfaces\":",
        "\"raw_frame_bytes\":\"AAAA\",\"surfaces\":",
    );
    assert_eq!(
        parse_payment_zone_attestations(bad_json.as_bytes()),
        Err(PaymentZoneError::InvalidField("unknown_field"))
    );

    emit_caplog(
        "vit011_duplicate_malformed_pan_and_credential_hygiene_fail_closed",
        "{\"hygiene_checks_refused\":5}",
        "{\"hygiene_checks_refused\":5}",
    );
    Ok(())
}

#[test]
fn vit011_decode_masks_defense_in_depth_outward_rounding_and_requires_source_attestation() -> Test {
    let manifest = fixture_manifest()?;
    let reg_source = &manifest.sources[0];
    let dining_source = &manifest.sources[1];
    let att = full_attestation(&manifest)?;
    let report = evaluate_site_payment_admission(&manifest, &[att], BASE_NOW_NS, None)
        .map_err(|(_, e)| e)?;
    let admitted_reg = &report.admitted_sources[0];
    let admitted_dining = &report.admitted_sources[1];

    // 1. Apply RGB8 defense-in-depth mask on a 10x10 image (mask x=100_000..500_000 -> [1,5), y=200_000..500_000 -> [2,5)).
    let mut rgb = vec![0xAAu8; 10 * 10 * 3];
    let receipt =
        apply_payment_decode_masks_rgb8(admitted_reg, reg_source, 10, 10, &mut rgb, [0, 0, 0])?;
    assert!(!receipt.satisfies_source_payment_floor);
    assert!(!receipt.grants_capture_authority);
    assert_eq!(receipt.masked_pixels, 12); // 4 cols * 3 rows
    assert_ne!(receipt.input_digest, receipt.output_digest);
    // Verify interior pixel (2, 3) is zeroed and exterior pixel (0, 0) is untouched.
    assert_eq!(&rgb[(3 * 10 + 2) * 3..(3 * 10 + 2) * 3 + 3], &[0, 0, 0]);
    assert_eq!(&rgb[0..3], &[0xAA, 0xAA, 0xAA]);

    // 2. Conservative outward rounding on odd image size (7x7):
    //    x=100_000/1_000_000 * 7 = 0.7 -> floor 0; (100_000+400_000)/1_000_000 * 7 = 3.5 -> ceil 4.
    let rect_odd = project_payment_mask_to_pixels(&reg_source.payment_masks[0], 7, 7)?;
    assert_eq!(rect_odd.x0, 0);
    assert_eq!(rect_odd.x1, 4);
    assert_eq!(rect_odd.y0, 1); // 0.2 * 7 = 1.4 -> floor 1
    assert_eq!(rect_odd.y1, 4); // 0.5 * 7 = 3.5 -> ceil 4

    // 3. Luma8 mask works identically and refuses an unattested source handle!
    let mut luma = vec![0xFFu8; 10 * 10];
    let luma_receipt =
        apply_payment_decode_masks_luma8(admitted_reg, reg_source, 10, 10, &mut luma, 0x00)?;
    assert_eq!(luma_receipt.masked_pixels, 12);
    assert_eq!(luma[3 * 10 + 2], 0x00);
    assert_eq!(luma[0], 0xFF);

    let err_no_att =
        apply_payment_decode_masks_luma8(admitted_dining, dining_source, 10, 10, &mut luma, 0x00)
            .expect_err("cannot emit defense-in-depth receipt without source attestation");
    assert_eq!(err_no_att, PaymentZoneError::MissingAttestation);

    let summary = format!(
        "{{\"masked_pixels\":{},\"satisfies_source_payment_floor\":{},\"receipt_digest\":\"{}\"}}",
        receipt.masked_pixels, receipt.satisfies_source_payment_floor, receipt.receipt_digest
    );
    emit_caplog(
        "vit011_decode_masks_defense_in_depth_outward_rounding_and_requires_source_attestation",
        &summary,
        &summary,
    );
    Ok(())
}
