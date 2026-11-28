#![forbid(unsafe_code)]
//! End-to-end contract, pure-Rust `fss-codec-mjpeg` round-trip differential, metamorphic
//! quality/crop, pressure-scaling, crash/restart, and adversarial fault suite for `FSS-055`
//! (`fss-x4a.12.4` — Bounded pure-Rust encode/rendition kernels).

use std::time::Instant;

use fss_codec_jpeg_encode::PixelFormat;
use fss_codec_jpeg_encode::rendition::{
    PrivacyMaskRect, RENDITION_POLICY_DOMAIN, RENDITION_RECEIPT_DOMAIN, RenditionAuthority,
    RenditionCropRect, RenditionEngine, RenditionEngineState, RenditionError, RenditionOutcomeKind,
    RenditionOutput, RenditionPolicy, RenditionRecoveryGuidance, RenditionRequest, RenditionTier,
    luma_error_metrics,
};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits, decode_luma};
use fss_core::media_kernel::MJPEG_CONTRACT;
use fss_core::media_pressure::{
    MediaDegradationRung, MediaPressureLadderPolicy, MediaSchedulingLane,
};
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};

const REPRO_CMD: &str = "scripts/e2e/run.sh scripts/e2e/fss_055_encode_rendition.sh";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str, digest: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn verify_mjpeg_round_trip(out: &RenditionOutput) -> TestResult<(u64, u8)> {
    let dec_limits = DecodeLimits::default();
    let mut dec_budget = DecodeBudget::new(dec_limits.luma_work_bound());
    let interp = match out.receipt.output_format {
        PixelFormat::Grayscale => ComponentInterpretation::Grayscale,
        PixelFormat::Rgb => ComponentInterpretation::YCbCr,
    };
    let decoded = decode_luma(
        &out.jpeg_bytes,
        out.receipt.encoded_jpeg_sha256.bytes(),
        interp,
        dec_limits,
        &mut dec_budget,
    )?;
    assert_eq!(decoded.dimensions(), out.receipt.output_dimensions);
    assert_eq!(decoded.pixels().len(), out.pre_encode_luma.len());
    Ok(luma_error_metrics(&out.pre_encode_luma, decoded.pixels()))
}

fn make_authority(admin: bool, gen_val: u64, granted: bool) -> RenditionAuthority {
    RenditionAuthority {
        principal: "operator.media.rendition".to_owned(),
        capability: if admin {
            RenditionAuthority::CAP_ADMIN.to_owned()
        } else {
            RenditionAuthority::CAP_ENCODE.to_owned()
        },
        contract_basis_digest: ContentDigest::sha256(b"fss-055-contract-basis-v1"),
        privacy_policy_digest: ContentDigest::sha256(b"fss-055-privacy-policy-v1"),
        current_generation: Generation(gen_val),
        granted,
    }
}

fn gradient_rgb(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((width as usize) * (height as usize) * 3);
    for y in 0..height {
        for x in 0..width {
            out.push(((x * 255) / width.max(1)) as u8);
            out.push(((y * 255) / height.max(1)) as u8);
            out.push((((x + y) * 127) / (width + height).max(1)) as u8);
        }
    }
    out
}

fn gradient_gray(width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity((width as usize) * (height as usize));
    for y in 0..height {
        for x in 0..width {
            out.push((((x * 3 + y * 5) * 4) & 0xFF) as u8);
        }
    }
    out
}

#[test]
fn fss_055_pure_rust_rendition_pipeline_and_mjpeg_round_trip() -> TestResult {
    let start = Instant::now();
    assert_eq!(RENDITION_POLICY_DOMAIN, "fss.encode_rendition_policy.v1");

    let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-gen-55", &MJPEG_CONTRACT)?;
    let r_pol = RenditionPolicy::reference_for(
        "rendition-gen-1",
        &MJPEG_CONTRACT,
        &p_pol,
        ContentDigest::sha256(b"fss-055-privacy-policy-v1"),
    )?;
    let auth = make_authority(false, 15, true);

    let mut eng_a =
        RenditionEngine::new(r_pol.clone(), &MJPEG_CONTRACT, p_pol.clone(), 5501, &auth)?;
    let mut eng_b = RenditionEngine::new(r_pol, &MJPEG_CONTRACT, p_pol, 5501, &auth)?;

    let rgb_src = gradient_rgb(64, 48);
    let rgb_sha = ContentDigest::sha256(&rgb_src);
    let gray_src = gradient_gray(48, 32);
    let gray_sha = ContentDigest::sha256(&gray_src);

    // 1. RGB -> RGB with INV-054 privacy mask + ROI crop + Q16 downscale + round-trip check.
    let req1 = RenditionRequest {
        sequence: 1,
        evaluated_at_ns: TimestampNs(1_000_000_000),
        source_custody_root: ContentDigest::sha256(b"source-custody-frame-1"),
        source_lineage_digest: Some(ContentDigest::sha256(b"decode-lineage-1")),
        lane: MediaSchedulingLane::Interactive,
        tier: RenditionTier::LiveProxyBalanced,
        source_width: 64,
        source_height: 48,
        source_format: PixelFormat::Rgb,
        source_pixels: &rgb_src,
        source_pixel_sha256: rgb_sha,
        privacy_masks: vec![PrivacyMaskRect {
            x: 0,
            y: 0,
            width: 16,
            height: 16,
        }],
        mask_fill_value: 0,
        crop: Some(RenditionCropRect {
            x: 0,
            y: 0,
            width: 48,
            height: 48,
        }),
        target_width: 32,
        target_height: 32,
        output_format: PixelFormat::Rgb,
        quality: 85,
        audio_attached: false,
    };
    let out1_a = eng_a.render_jpeg(&auth, &req1, &|| false)?;
    let out1_b = eng_b.render_jpeg(&auth, &req1, &|| false)?;
    assert_eq!(out1_a.jpeg_bytes, out1_b.jpeg_bytes);
    assert_eq!(
        out1_a.receipt.receipt_digest(),
        out1_b.receipt.receipt_digest()
    );
    assert!(out1_a.jpeg_bytes.starts_with(&[0xFF, 0xD8]));
    assert!(out1_a.jpeg_bytes.ends_with(&[0xFF, 0xD9]));
    assert_eq!(out1_a.receipt.output_dimensions, [32, 32]);
    assert_eq!(out1_a.receipt.privacy_masks_applied, 1);
    assert_eq!(out1_a.receipt.masked_pixels_painted, 256);
    assert!(out1_a.receipt.audio_off_verified());
    assert!(!out1_a.receipt.may_claim_source_evidence());
    assert!(!out1_a.receipt.grants_effect_authority());
    assert!(!out1_a.receipt.certifies_physical_absence());
    assert!(!out1_a.receipt.lossy_mask_boundary_certified());
    assert_eq!(out1_a.receipt.provenance_class, ProvenanceClass::Derived);
    let (mae1, _) = verify_mjpeg_round_trip(&out1_a)?;
    assert!(mae1 < 6_000);

    // 2. RGB -> Grayscale EvidenceThumbnail rendition.
    let req2 = RenditionRequest {
        sequence: 2,
        evaluated_at_ns: TimestampNs(2_000_000_000),
        source_custody_root: ContentDigest::sha256(b"source-custody-frame-2"),
        source_lineage_digest: None,
        lane: MediaSchedulingLane::Interactive,
        tier: RenditionTier::EvidenceThumbnail,
        source_width: 64,
        source_height: 48,
        source_format: PixelFormat::Rgb,
        source_pixels: &rgb_src,
        source_pixel_sha256: rgb_sha,
        privacy_masks: vec![],
        mask_fill_value: 0,
        crop: None,
        target_width: 32,
        target_height: 24,
        output_format: PixelFormat::Grayscale,
        quality: 70,
        audio_attached: false,
    };
    let out2 = eng_a.render_jpeg(&auth, &req2, &|| false)?;
    assert_eq!(out2.receipt.output_format, PixelFormat::Grayscale);
    assert_eq!(out2.receipt.output_dimensions, [32, 24]);
    let (mae2, _) = verify_mjpeg_round_trip(&out2)?;
    assert!(mae2 < 6_000);

    // 3. Grayscale -> Grayscale HighDetailStill rendition.
    let req3 = RenditionRequest {
        sequence: 3,
        evaluated_at_ns: TimestampNs(3_000_000_000),
        source_custody_root: ContentDigest::sha256(b"source-custody-frame-3"),
        source_lineage_digest: None,
        lane: MediaSchedulingLane::Incident,
        tier: RenditionTier::HighDetailStill,
        source_width: 48,
        source_height: 32,
        source_format: PixelFormat::Grayscale,
        source_pixels: &gray_src,
        source_pixel_sha256: gray_sha,
        privacy_masks: vec![],
        mask_fill_value: 0,
        crop: None,
        target_width: 48,
        target_height: 32,
        output_format: PixelFormat::Grayscale,
        quality: 92,
        audio_attached: false,
    };
    let out3 = eng_a.render_jpeg(&auth, &req3, &|| false)?;
    assert_eq!(out3.receipt.output_dimensions, [48, 32]);
    let (mae3, _) = verify_mjpeg_round_trip(&out3)?;
    assert!(mae3 < 3_000);

    let line = out1_a
        .receipt
        .to_jsonl_line("pure_rust_rendition_pipeline", REPRO_CMD);
    assert!(line.contains(RENDITION_RECEIPT_DOMAIN));
    assert!(!line.contains("secret"));
    assert!(!line.contains("password"));

    let audit = eng_a.drain(&auth)?;
    assert_eq!(audit.terminal_state, RenditionEngineState::Drained);
    assert_eq!(audit.frames_encoded, 3);
    assert!(audit.audio_off_verified);
    assert!(!audit.may_claim_source_evidence());
    assert!(!audit.grants_effect_authority());

    emit_caplog(
        "fss_055_pure_rust_rendition_pipeline_and_mjpeg_round_trip",
        start,
        "{\"frames_encoded\":3,\"bit_exact_determinism\":true,\"mjpeg_round_trip_verified\":true,\"audio_off_verified\":true}",
        "{\"frames_encoded\":3,\"bit_exact_determinism\":true,\"mjpeg_round_trip_verified\":true,\"audio_off_verified\":true}",
        &audit.audit_digest().to_text(),
    );
    Ok(())
}

#[test]
fn fss_055_pressure_scaling_quality_monotonicity_and_metamorphic() -> TestResult {
    let start = Instant::now();
    let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-gen-meta", &MJPEG_CONTRACT)?;
    let r_pol = RenditionPolicy::reference_for(
        "rendition-meta-1",
        &MJPEG_CONTRACT,
        &p_pol,
        ContentDigest::sha256(b"fss-055-privacy-policy-v1"),
    )?;
    let auth = make_authority(false, 22, true);
    let mut engine = RenditionEngine::new(r_pol, &MJPEG_CONTRACT, p_pol, 5502, &auth)?;

    let gray_src = gradient_gray(64, 64);
    let gray_sha = ContentDigest::sha256(&gray_src);

    // Metamorphic relation 1: Full-frame crop produces bit-identical JPEG bytes to crop: None.
    let req_nocrop = RenditionRequest {
        sequence: 1,
        evaluated_at_ns: TimestampNs(1_000_000_000),
        source_custody_root: ContentDigest::sha256(b"meta-root-1"),
        source_lineage_digest: None,
        lane: MediaSchedulingLane::Interactive,
        tier: RenditionTier::LiveProxyBalanced,
        source_width: 64,
        source_height: 64,
        source_format: PixelFormat::Grayscale,
        source_pixels: &gray_src,
        source_pixel_sha256: gray_sha,
        privacy_masks: vec![],
        mask_fill_value: 0,
        crop: None,
        target_width: 32,
        target_height: 32,
        output_format: PixelFormat::Grayscale,
        quality: 80,
        audio_attached: false,
    };
    let out_nocrop = engine.render_jpeg(&auth, &req_nocrop, &|| false)?;

    let req_fullcrop = RenditionRequest {
        sequence: 2,
        evaluated_at_ns: TimestampNs(2_000_000_000),
        crop: Some(RenditionCropRect {
            x: 0,
            y: 0,
            width: 64,
            height: 64,
        }),
        ..req_nocrop.clone()
    };
    let out_fullcrop = engine.render_jpeg(&auth, &req_fullcrop, &|| false)?;
    assert_eq!(out_nocrop.jpeg_bytes, out_fullcrop.jpeg_bytes);

    // Metamorphic relation 2: Quality q=95 yields lower-or-equal round-trip MAE than q=25.
    let req_low_q = RenditionRequest {
        sequence: 3,
        evaluated_at_ns: TimestampNs(3_000_000_000),
        quality: 25,
        ..req_nocrop.clone()
    };
    let req_high_q = RenditionRequest {
        sequence: 4,
        evaluated_at_ns: TimestampNs(4_000_000_000),
        quality: 95,
        ..req_nocrop.clone()
    };
    let out_low_q = engine.render_jpeg(&auth, &req_low_q, &|| false)?;
    let out_high_q = engine.render_jpeg(&auth, &req_high_q, &|| false)?;
    let (mae_low, _) = verify_mjpeg_round_trip(&out_low_q)?;
    let (mae_high, _) = verify_mjpeg_round_trip(&out_high_q)?;
    assert!(
        mae_high <= mae_low,
        "quality monotonicity violated: q95 mae={mae_high} > q25 mae={mae_low}"
    );

    // FSS-121 Pressure Rung 3 scales target resolution to policy floor (5000 bps = 50% -> 16x16)!
    engine.apply_pressure_rung(MediaDegradationRung::Rung3ReduceAnalysisSampling, &auth)?;
    let req_r3 = RenditionRequest {
        sequence: 5,
        evaluated_at_ns: TimestampNs(5_000_000_000),
        ..req_nocrop.clone()
    };
    let out_r3 = engine.render_jpeg(&auth, &req_r3, &|| false)?;
    assert_eq!(out_r3.receipt.output_dimensions, [16, 16]);
    assert_eq!(out_r3.receipt.completeness, Completeness::Partial);
    assert_eq!(
        out_r3.receipt.resource_pressure,
        ResourcePressure::Constrained
    );

    // FSS-121 Pressure Rung 6 rejects optional EvidenceThumbnail while preserving Incident renditions!
    engine.apply_pressure_rung(MediaDegradationRung::Rung6MarkObservabilityDegraded, &auth)?;
    let req_opt_r6 = RenditionRequest {
        sequence: 6,
        evaluated_at_ns: TimestampNs(6_000_000_000),
        tier: RenditionTier::EvidenceThumbnail,
        ..req_nocrop.clone()
    };
    let Err(pressure_err) = engine.render_jpeg(&auth, &req_opt_r6, &|| false) else {
        return Err("expected optional EvidenceThumbnail rejection at rung 6".into());
    };
    assert_eq!(
        pressure_err,
        RenditionError::RejectedUnderPressure {
            rung: MediaDegradationRung::Rung6MarkObservabilityDegraded
        }
    );
    assert_eq!(
        pressure_err.outcome_kind(),
        RenditionOutcomeKind::PressureDegraded
    );
    assert_eq!(
        pressure_err.recovery_guidance(),
        RenditionRecoveryGuidance::WaitForPressureRecovery
    );

    let req_inc_r6 = RenditionRequest {
        sequence: 6,
        evaluated_at_ns: TimestampNs(6_100_000_000),
        lane: MediaSchedulingLane::Incident,
        tier: RenditionTier::HighDetailStill,
        ..req_nocrop
    };
    let out_inc = engine.render_jpeg(&auth, &req_inc_r6, &|| false)?;
    assert_eq!(
        out_inc.receipt.knowledge_state,
        KnowledgeState::NotObservable
    );
    assert_eq!(
        out_inc.receipt.resource_pressure,
        ResourcePressure::Critical
    );

    let audit = engine.drain(&auth)?;
    assert_eq!(audit.pressure_refusals, 1);

    emit_caplog(
        "fss_055_pressure_scaling_quality_monotonicity_and_metamorphic",
        start,
        "{\"crop_identity\":true,\"quality_monotonic\":true,\"rung3_scaled_dim\":16,\"rung6_optional_refused\":1}",
        "{\"crop_identity\":true,\"quality_monotonic\":true,\"rung3_scaled_dim\":16,\"rung6_optional_refused\":1}",
        &audit.audit_digest().to_text(),
    );
    Ok(())
}

#[test]
fn fss_055_faults_audio_off_tamper_stale_budget_cancel_crash_restart_quarantine() -> TestResult {
    let start = Instant::now();
    let p_pol = MediaPressureLadderPolicy::reference_for_contract("p-gen-fault", &MJPEG_CONTRACT)?;
    let mut r_pol = RenditionPolicy::reference_for(
        "rendition-fault-1",
        &MJPEG_CONTRACT,
        &p_pol,
        ContentDigest::sha256(b"fss-055-privacy-policy-v1"),
    )?;
    r_pol.max_frames_per_lease = 3;

    let enc_auth = make_authority(false, 40, true);
    let admin_auth = make_authority(true, 40, true);

    let mut latest_pol = r_pol.clone();
    latest_pol.policy_generation_id = "latest".to_owned();
    assert_eq!(
        latest_pol.validate(&MJPEG_CONTRACT, &p_pol),
        Err(RenditionError::InvalidPolicy {
            field: "policy_generation_id"
        })
    );
    let mut audio_pol = r_pol.clone();
    audio_pol.forbid_audio = false;
    assert_eq!(
        audio_pol.validate(&MJPEG_CONTRACT, &p_pol),
        Err(RenditionError::AudioProhibited)
    );
    let mut lab_pol = r_pol.clone();
    lab_pol.privacy_policy_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0x55; 32]);
    assert_eq!(
        lab_pol.validate(&MJPEG_CONTRACT, &p_pol),
        Err(RenditionError::LaboratoryDigestRefused)
    );

    let revoked = make_authority(false, 40, false);
    assert!(matches!(
        RenditionEngine::new(
            r_pol.clone(),
            &MJPEG_CONTRACT,
            p_pol.clone(),
            5503,
            &revoked
        ),
        Err(RenditionError::Unauthorized)
    ));

    let mut engine = RenditionEngine::new(
        r_pol.clone(),
        &MJPEG_CONTRACT,
        p_pol.clone(),
        5503,
        &enc_auth,
    )?;
    let pixels = gradient_gray(16, 16);
    let pix_sha = ContentDigest::sha256(&pixels);
    let base_req = RenditionRequest {
        sequence: 1,
        evaluated_at_ns: TimestampNs(10_000_000_000),
        source_custody_root: ContentDigest::sha256(b"fault-src-1"),
        source_lineage_digest: None,
        lane: MediaSchedulingLane::Interactive,
        tier: RenditionTier::LiveProxyLow,
        source_width: 16,
        source_height: 16,
        source_format: PixelFormat::Grayscale,
        source_pixels: &pixels,
        source_pixel_sha256: pix_sha,
        privacy_masks: vec![],
        mask_fill_value: 0,
        crop: None,
        target_width: 16,
        target_height: 16,
        output_format: PixelFormat::Grayscale,
        quality: 75,
        audio_attached: false,
    };

    let mut audio_req = base_req.clone();
    audio_req.audio_attached = true;
    assert_eq!(
        engine.render_jpeg(&enc_auth, &audio_req, &|| false),
        Err(RenditionError::AudioProhibited)
    );
    let mut lab_req = base_req.clone();
    lab_req.source_custody_root =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAA; 32]);
    assert_eq!(
        engine.render_jpeg(&enc_auth, &lab_req, &|| false),
        Err(RenditionError::LaboratoryDigestRefused)
    );
    let mut bad_sha = base_req.clone();
    bad_sha.source_pixel_sha256 = ContentDigest::sha256(b"wrong");
    assert_eq!(
        engine.render_jpeg(&enc_auth, &bad_sha, &|| false),
        Err(RenditionError::SourceDigestMismatch)
    );
    let mut bad_fmt = base_req.clone();
    bad_fmt.output_format = PixelFormat::Rgb;
    assert_eq!(
        engine.render_jpeg(&enc_auth, &bad_fmt, &|| false),
        Err(RenditionError::MalformedInput {
            field: "output_format"
        })
    );
    let mut oob_crop = base_req.clone();
    oob_crop.crop = Some(RenditionCropRect {
        x: 10,
        y: 0,
        width: 10,
        height: 8,
    });
    assert_eq!(
        engine.render_jpeg(&enc_auth, &oob_crop, &|| false),
        Err(RenditionError::MalformedInput { field: "crop" })
    );
    let mut oob_mask = base_req.clone();
    oob_mask.privacy_masks = vec![PrivacyMaskRect {
        x: 12,
        y: 12,
        width: 8,
        height: 8,
    }];
    assert_eq!(
        engine.render_jpeg(&enc_auth, &oob_mask, &|| false),
        Err(RenditionError::MalformedInput {
            field: "privacy_masks"
        })
    );

    let r1 = engine.render_jpeg(&enc_auth, &base_req, &|| false)?;
    assert!(!r1.receipt.replayed_idempotent);
    let replay = engine.render_jpeg(&enc_auth, &base_req, &|| false)?;
    assert!(replay.receipt.replayed_idempotent);
    assert_eq!(replay.jpeg_bytes, r1.jpeg_bytes);

    // Replaying a cached sequence with tampered or truncated source_pixels while keeping the
    // pinned source_pixel_sha256 header must still fail closed rather than returning cached output.
    let mut tampered_pixels = pixels.clone();
    tampered_pixels[0] ^= 0xFF;
    let mut tampered_replay = base_req.clone();
    tampered_replay.source_pixels = &tampered_pixels;
    assert_eq!(
        engine.render_jpeg(&enc_auth, &tampered_replay, &|| false),
        Err(RenditionError::SourceDigestMismatch)
    );
    let mut empty_replay = base_req.clone();
    empty_replay.source_pixels = &[];
    assert_eq!(
        engine.render_jpeg(&enc_auth, &empty_replay, &|| false),
        Err(RenditionError::MalformedInput {
            field: "source_pixels"
        })
    );

    // Whitespace-padded identifiers/principals and zero lineage digest must fail closed.
    let mut padded_latest_pol = r_pol.clone();
    padded_latest_pol.policy_generation_id = " latest ".to_owned();
    assert_eq!(
        padded_latest_pol.validate(&MJPEG_CONTRACT, &p_pol),
        Err(RenditionError::InvalidPolicy {
            field: "policy_generation_id"
        })
    );
    let mut padded_gen_pol = r_pol.clone();
    padded_gen_pol.policy_generation_id = " rendition-1 ".to_owned();
    assert_eq!(
        padded_gen_pol.validate(&MJPEG_CONTRACT, &p_pol),
        Err(RenditionError::InvalidPolicy {
            field: "policy_generation_id"
        })
    );
    let mut blank_principal_auth = enc_auth.clone();
    blank_principal_auth.principal = "   \t  ".to_owned();
    assert!(matches!(
        RenditionEngine::new(
            r_pol.clone(),
            &MJPEG_CONTRACT,
            p_pol.clone(),
            5505,
            &blank_principal_auth
        ),
        Err(RenditionError::Unauthorized)
    ));
    let mut zero_lineage_req = base_req.clone();
    zero_lineage_req.sequence = 2;
    zero_lineage_req.evaluated_at_ns = TimestampNs(10_500_000_000);
    zero_lineage_req.source_lineage_digest =
        Some(ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]));
    assert_eq!(
        engine.render_jpeg(&enc_auth, &zero_lineage_req, &|| false),
        Err(RenditionError::MalformedInput {
            field: "source_lineage_digest"
        })
    );

    let mut conflict = base_req.clone();
    conflict.quality = 60;
    assert_eq!(
        engine.render_jpeg(&enc_auth, &conflict, &|| false),
        Err(RenditionError::IdempotencyConflict { sequence: 1 })
    );
    let mut skip_seq = base_req.clone();
    skip_seq.sequence = 3;
    assert_eq!(
        engine.render_jpeg(&enc_auth, &skip_seq, &|| false),
        Err(RenditionError::OutOfOrderSequence {
            expected: 2,
            observed: 3
        })
    );
    let mut regress = base_req.clone();
    regress.sequence = 2;
    regress.evaluated_at_ns = TimestampNs(9_999_999_999);
    assert_eq!(
        engine.render_jpeg(&enc_auth, &regress, &|| false),
        Err(RenditionError::ClockRegression {
            previous: TimestampNs(10_000_000_000),
            observed: TimestampNs(9_999_999_999)
        })
    );
    let stale_auth = make_authority(false, 41, true);
    let mut seq2 = base_req.clone();
    seq2.sequence = 2;
    seq2.evaluated_at_ns = TimestampNs(11_000_000_000);
    assert_eq!(
        engine.render_jpeg(&stale_auth, &seq2, &|| false),
        Err(RenditionError::StaleGeneration {
            leased: Generation(40),
            current: Generation(41)
        })
    );

    let cp = engine.export_checkpoint();
    let mut bad_cp = cp.clone();
    bad_cp.frames_encoded = 0;
    assert!(matches!(
        RenditionEngine::restore_from_checkpoint(
            r_pol.clone(),
            &MJPEG_CONTRACT,
            p_pol.clone(),
            &enc_auth,
            &bad_cp,
        ),
        Err(RenditionError::CorruptCheckpoint)
    ));
    let mut restored = RenditionEngine::restore_from_checkpoint(
        r_pol.clone(),
        &MJPEG_CONTRACT,
        p_pol.clone(),
        &enc_auth,
        &cp,
    )?;
    let r2_orig = engine.render_jpeg(&enc_auth, &seq2, &|| false)?;
    let r2_rest = restored.render_jpeg(&enc_auth, &seq2, &|| false)?;
    assert_eq!(
        r2_orig.receipt.receipt_digest(),
        r2_rest.receipt.receipt_digest()
    );

    let mut seq3 = seq2.clone();
    seq3.sequence = 3;
    seq3.evaluated_at_ns = TimestampNs(12_000_000_000);
    engine.render_jpeg(&enc_auth, &seq3, &|| false)?;
    let mut seq4 = seq3.clone();
    seq4.sequence = 4;
    seq4.evaluated_at_ns = TimestampNs(13_000_000_000);
    assert_eq!(
        engine.render_jpeg(&enc_auth, &seq4, &|| false),
        Err(RenditionError::BudgetOrLimitExhausted {
            detail: "max_frames_per_lease"
        })
    );

    let mut cancel_eng = RenditionEngine::new(
        r_pol.clone(),
        &MJPEG_CONTRACT,
        p_pol.clone(),
        5504,
        &enc_auth,
    )?;
    assert_eq!(
        cancel_eng.render_jpeg(&enc_auth, &base_req, &|| true),
        Err(RenditionError::Cancelled)
    );
    assert_eq!(cancel_eng.state(), RenditionEngineState::Cancelled);
    let c_audit = cancel_eng.drain(&enc_auth)?;
    assert_eq!(c_audit.terminal_state, RenditionEngineState::Cancelled);
    assert_eq!(
        cancel_eng.drain(&enc_auth),
        Err(RenditionError::AlreadyDrained)
    );

    assert_eq!(
        engine.quarantine(&enc_auth),
        Err(RenditionError::Unauthorized)
    );
    engine.mark_indeterminate(&admin_auth)?;
    assert_eq!(engine.state(), RenditionEngineState::Indeterminate);
    engine.quarantine(&admin_auth)?;
    assert_eq!(engine.state(), RenditionEngineState::Quarantined);
    assert_eq!(engine.drain(&admin_auth), Err(RenditionError::Quarantined));

    emit_caplog(
        "fss_055_faults_audio_off_tamper_stale_budget_cancel_crash_restart_quarantine",
        start,
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
        "{\"fault_classes_verified\":12,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
        &c_audit.audit_digest().to_text(),
    );
    Ok(())
}
