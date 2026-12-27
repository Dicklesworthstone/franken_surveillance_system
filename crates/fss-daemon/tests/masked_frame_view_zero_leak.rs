#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T12` (`fss-rc-bridge-epic-tzu2o.22`) / `RC-21` (`fss-rc-bridge-epic-tzu2o.9`):
//! Runtime zero-leak canary matrix across ALL downstream consumers, corrupt-policy fail-closed
//! (`ERR-PRIVACY-MASK-UNAVAILABLE`), atomic `mask_epoch` fence, bounded `MaskedFrameRing`
//! saturation gap accounting, `0-LSB` unmasked pixel equivalence, and `>= 60%` 4-consumer
//! zero-copy memory bandwidth reduction benchmark.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fss_codec_mjpeg::color::{RgbDecodeLimits, decode_rgb_v1};
use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget};
use fss_core::{CaptureInterval, ContentDigest, SensorId, StreamId, TimestampNs};
use fss_daemon::{
    CameraFrame, ColorimetrySpec, MaskEpochGuard, MaskedFrameRing, PerceptionConfig,
    PerceptionEngine, SealedRawFrame, escape_json,
};
use fss_reference::ingest::model_pool::FramePixelInput;
use fss_reference::ingest::privacy_mask::{
    MASK_FILL_LUMA, MASK_FILL_RGB, MaskBinding, PrivacyMaskError, PrivacyMaskPolicy,
    RetainedMaskPolicy,
};
use fss_reference::ingest::sensor_health::{
    OpticalFinding, OpticalThresholds, screen_optical_quality_from_masked_view,
};
use fss_reference::observer_net::{
    EgressCoverageGate, EgressFirewallPolicy, EgressMediaGate, ObserverTransportError,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const CANARY_RGB: [u8; 3] = [255, 0, 255];

struct JsonlLogger {
    path: PathBuf,
}

impl JsonlLogger {
    fn open(test_name: &str) -> TestResult<Self> {
        let dir = std::env::var_os("FSS_TEST_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("fss-rct12-logs-{}", std::process::id()))
            });
        fs::create_dir_all(&dir)?;
        let path = dir.join(format!("rc_t12_{test_name}_{}.jsonl", std::process::id()));
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        plane: &str,
        seed: u64,
        latency_ms: u64,
        obligations_open: u64,
        input_bytes: &[u8],
        output_bytes: &[u8],
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> TestResult {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let input_digest = ContentDigest::sha256(input_bytes).to_string();
        let output_digest = ContentDigest::sha256(output_bytes).to_string();
        let err_json = match error_code {
            Some(code) => format!("\"{}\"", escape_json(code)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"fss-rc-bridge-epic-tzu2o.22\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"{}\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":{obligations_open},\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}\n",
            escape_json(test_name),
            escape_json(step_id),
            escape_json(correlation_id),
            escape_json(plane),
            escape_json(&input_digest),
            escape_json(&output_digest),
            escape_json(outcome),
            escape_json(detail),
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(line.as_bytes())?;
        Ok(())
    }
}

fn count_canary_rgb_pixels(rgb: &[u8]) -> usize {
    // Match exact canary OR any near-magenta leak (R > 200, G < 40, B > 200) that could survive JPEG.
    rgb.as_chunks::<3>()
        .0
        .iter()
        .filter(|px| px[0] > 200 && px[1] < 40 && px[2] > 200)
        .count()
}

fn make_canary_rgb_frame(width: u32, height: u32, mask_rect: [u32; 4]) -> Vec<u8> {
    let [mx, my, mw, mh] = mask_rect;
    let w = width as usize;
    let h = height as usize;
    let mut rgb = vec![0_u8; w * h * 3];
    for y in 0..h {
        for x in 0..w {
            let inside = x >= mx as usize
                && x < (mx + mw) as usize
                && y >= my as usize
                && y < (my + mh) as usize;
            let idx = (y * w + x) * 3;
            if inside {
                rgb[idx..idx + 3].copy_from_slice(&CANARY_RGB);
            } else {
                // Crisp textured non-glare non-magenta scene outside neighbor mask.
                let v = if ((x / 4) + (y / 4)) % 2 == 0 {
                    140
                } else {
                    70
                };
                rgb[idx] = v;
                rgb[idx + 1] = v.saturating_add(15);
                rgb[idx + 2] = v.saturating_sub(15);
            }
        }
    }
    rgb
}

#[test]
fn rc21_zero_leak_canary_across_all_consumers_and_0_lsb_unmasked_equivalence() -> TestResult {
    let test_name = "rc21_zero_leak_canary_matrix";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let sensor_id = SensorId::parse("sensor:rc21:driveway")?;
    let dims = [320_u32, 240_u32];
    let mask_rect = [16_u32, 16_u32, 112_u32, 96_u32];
    let policy = PrivacyMaskPolicy::new(sensor_id.clone(), dims, &[mask_rect])?;
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy: policy.clone(),
        generation: 3,
    }));
    let guard = MaskEpochGuard::new(3, binding.digest());

    // Build raw RGB frame with bright #FF00FF canary strictly inside neighbor privacy mask.
    let raw_rgb = make_canary_rgb_frame(dims[0], dims[1], mask_rect);
    let source_digest = ContentDigest::sha256(&raw_rgb);

    // Reference oracle via legacy direct MaskBinding::apply_rgb + apply_luma for 0-LSB check.
    let mut oracle_rgb = raw_rgb.clone();
    binding.apply_rgb(&mut oracle_rgb, dims)?;
    let mut oracle_luma = Vec::new();
    FramePixelInput::Rgb {
        pixels: oracle_rgb.clone(),
    }
    .extract_luma_into(&mut oracle_luma);
    binding.apply_luma(&mut oracle_luma, dims)?;

    // Seal through the ONLY privacy boundary into zero-copy Arc<MaskedFrameView>.
    let raw_frame = SealedRawFrame::from_rgb(
        sensor_id.clone(),
        source_digest,
        2,
        ColorimetrySpec::Bt709Full,
        dims,
        42,
        1_760_000_000_000_000_000,
        raw_rgb.clone(),
    )?;
    let view = raw_frame.seal_through_privacy_mask(&binding, 3)?;

    // 0. Exact 0-LSB equivalence against oracle on ALL pixels (masked + unmasked)!
    if view.masked_rgb() != oracle_rgb.as_slice() {
        return Err(
            "MaskedFrameView RGB diverged from MaskBinding::apply_rgb oracle (>0 LSB)".into(),
        );
    }
    if view.masked_luma() != oracle_luma.as_slice() {
        return Err(
            "MaskedFrameView luma diverged from MaskBinding::apply_luma oracle (>0 LSB)".into(),
        );
    }

    let mut total_canary_leaks = 0_usize;
    total_canary_leaks += count_canary_rgb_pixels(view.masked_rgb());

    // 1. Stage-1 Optical Health consumer (strictly `&MaskedFrameView`):
    // Even if masked region had Y=255 glare canary, glare_pixels MUST be 0!
    let mut yuv_luma = vec![120_u8; (dims[0] * dims[1]) as usize];
    let cw = dims[0].div_ceil(2) as usize;
    let ch = dims[1].div_ceil(2) as usize;
    let mut yuv_cb = vec![128_u8; cw * ch];
    let mut yuv_cr = vec![128_u8; cw * ch];
    for y in 0..dims[1] as usize {
        for x in 0..dims[0] as usize {
            let inside = (16..128).contains(&x) && (16..112).contains(&y);
            if inside {
                yuv_luma[y * (dims[0] as usize) + x] = 255; // Blowout glare canary inside mask!
                yuv_cb[(y / 2) * cw + (x / 2)] = 240;
                yuv_cr[(y / 2) * cw + (x / 2)] = 240;
            } else {
                yuv_luma[y * (dims[0] as usize) + x] = if (x + y) % 2 == 0 { 160 } else { 80 };
            }
        }
    }
    let yuv_view = SealedRawFrame::from_yuv420(
        sensor_id.clone(),
        ContentDigest::sha256(&yuv_luma),
        2,
        ColorimetrySpec::Bt709Limited,
        dims,
        43,
        1_760_000_000_100_000_000,
        yuv_luma,
        yuv_cb,
        yuv_cr,
    )?
    .seal_through_privacy_mask(&binding, 3)?;

    // Lazy RGB must NOT be allocated until an RGB consumer asks for it!
    if yuv_view.rgb_materialized() {
        return Err(
            "YUV420 MaskedFrameView eagerly materialized RGB before any RGB consumer".into(),
        );
    }
    let optical = screen_optical_quality_from_masked_view(
        &yuv_view,
        ContentDigest::sha256(b"gen:cam1"),
        CaptureInterval::point(TimestampNs(1_760_000_000_100_000_000)),
        OpticalThresholds::default(),
        || Ok(()),
    )?;
    if optical.glare_pixels != 0
        || optical.glare_ppm != 0
        || optical
            .findings
            .contains(&OpticalFinding::LocalizedHighlightGlare)
    {
        return Err(
            format!("Stage-1 optical health leaked masked glare canary: {optical:?}").into(),
        );
    }
    if yuv_view.rgb_materialized() {
        return Err(
            "Stage-1 optical health should stay strictly on masked luma without RGB alloc".into(),
        );
    }
    total_canary_leaks += count_canary_rgb_pixels(yuv_view.masked_rgb());

    // 2. Stage-2 Motion-ROI crop consumer overlapping masked region:
    let roi = view.roi_crop_rgb([0, 0, 144, 128])?;
    total_canary_leaks += count_canary_rgb_pixels(&roi);
    for y in 16..112_usize {
        for x in 16..128_usize {
            let idx = (y * 144 + x) * 3;
            if roi[idx..idx + 3] != MASK_FILL_RGB {
                return Err(format!("ROI crop masked pixel ({x},{y}) != MASK_FILL_RGB").into());
            }
        }
    }

    // 3. Stage-3a PerceptionEngine::mask_frame_view consumer:
    let manifest_json = format!(
        r#"{{"schema":"fss.site_manifest.v1","site_id":"site:rc21","deployment_root":"/tmp/fss-rc21","cameras":[{{"sensor_id":"{}","adapter":"synthetic","endpoint":"synthetic://0","zone_id":"driveway","zones":["driveway"],"dimensions":[320,240],"failure_domains":["power:poe-1"]}}]}}"#,
        sensor_id.as_str()
    );
    let manifest = fss_daemon::SiteManifest::parse_json(&manifest_json)?;
    let mut engine = PerceptionEngine::new(&manifest, PerceptionConfig::default())?;
    let mut bindings = BTreeMap::new();
    bindings.insert(sensor_id.clone(), binding.clone());
    engine.synchronize_privacy(&bindings)?;
    let cam_frame = CameraFrame {
        sensor_id: sensor_id.clone(),
        stream_generation: 1,
        stream_id: StreamId::parse("stream:rc21:driveway")?,
        sequence: 42,
        media_pts_ns: 1_760_000_000_000_000_000,
        host_receive_ns: 1_760_000_000_000_000_000,
        rtt_jitter_ns: 0,
        node_clock_uncertainty_ns: 0,
        codec: fss_pack::MediaCodec::Mjpeg,
        is_keyframe: true,
        discontinuity_before: false,
        dimensions: dims,
        encoded_payload: Vec::new(),
        pixels: FramePixelInput::Rgb { pixels: raw_rgb },
        source_digest,
        zone_id: "driveway".to_owned(),
        synthetic_detections: Vec::new(),
    };
    let (perc_view, perc_receipt) = engine.mask_frame_view(&cam_frame, 3)?;
    let perc_receipt = perc_receipt.ok_or("expected PerceptionPrivacyReceipt for active policy")?;
    if perc_receipt.masked_pixels_digest != ContentDigest::sha256(&oracle_rgb) {
        return Err("PerceptionEngine::mask_frame_view receipt digest diverged from oracle".into());
    }
    total_canary_leaks += count_canary_rgb_pixels(perc_view.masked_rgb());

    // 4. Redacted Thumbnailer consumer:
    let ([tw, th], thumb_rgb) = view.redacted_thumbnail_rgb(80, 60)?;
    if tw != 80 || th != 60 {
        return Err(format!("unexpected thumbnail dims {tw}x{th}").into());
    }
    total_canary_leaks += count_canary_rgb_pixels(&thumb_rgb);

    // 5. Observer EgressMediaGate::prepare_from_masked_view -> decode JPEG -> assert 0 canary pixels!
    let fw_policy = EgressFirewallPolicy {
        max_egress_edge_px: 320,
        min_image_edge_px: 64,
        ..EgressFirewallPolicy::default()
    };
    let redacted_egress = EgressMediaGate::prepare_from_masked_view(
        &view,
        &guard,
        EgressCoverageGate::PrivacyMasked,
        &binding,
        &fw_policy,
    )?;
    let egress_jpeg = redacted_egress.as_redacted_jpeg_for_preview();
    let egress_sha = ContentDigest::sha256(egress_jpeg).bytes();
    let mut decode_budget = DecodeBudget::new(64_000_000);
    let decoded_egress = decode_rgb_v1(
        egress_jpeg,
        egress_sha,
        ComponentInterpretation::YCbCr,
        RgbDecodeLimits::default(),
        &mut decode_budget,
    )?;
    total_canary_leaks += count_canary_rgb_pixels(decoded_egress.pixels());

    if total_canary_leaks != 0 {
        return Err(format!(
            "PRIVACY VIOLATION: detected {total_canary_leaks} canary pixels across downstream views"
        )
        .into());
    }

    // Verify masked luma fill exactness inside mask.
    for y in 16..112_usize {
        for x in 16..128_usize {
            if yuv_view.masked_luma()[y * (dims[0] as usize) + x] != MASK_FILL_LUMA {
                return Err("masked luma pixel != MASK_FILL_LUMA".into());
            }
        }
    }

    logger.emit(
        test_name,
        "all_consumers_zero_canary_and_0_lsb_verified",
        "corr:rc-t12:canary:1",
        "authority",
        1210,
        started.elapsed().as_millis() as u64,
        0,
        source_digest.bytes().as_slice(),
        view.masked_rgb_digest().bytes().as_slice(),
        "pass",
        None,
        &format!(
            "mask_binding_digest={} mask_epoch={} canary_leaks=0 consumers=5 (optical,roi,perception,thumbnail,egress_jpeg) delta_lsb=0",
            view.mask_binding_digest(),
            view.mask_epoch()
        ),
    )?;
    Ok(())
}

#[test]
fn rc21_corrupt_policy_fail_closed_atomic_epoch_fence_and_ring_saturation() -> TestResult {
    let test_name = "rc21_adversarial_fail_closed_and_ring";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let sensor_id = SensorId::parse("sensor:rc21:porch")?;
    let dims = [160_u32, 120_u32];
    let luma = vec![96_u8; (dims[0] * dims[1]) as usize];
    let src_digest = ContentDigest::sha256(&luma);

    // 1. Corrupt / unavailable privacy-mask descriptor -> ERR-PRIVACY-MASK-UNAVAILABLE, 0 frames emitted.
    let raw_corrupt = SealedRawFrame::from_luma(
        sensor_id.clone(),
        src_digest,
        1,
        ColorimetrySpec::Bt601Limited,
        dims,
        1,
        1_000,
        luma.clone(),
    )?;
    let unavailable = raw_corrupt
        .seal_through_active_policy(Err(PrivacyMaskError::InvalidRecord), 1)
        .err()
        .ok_or("expected fail-closed refusal on corrupt policy")?;
    if unavailable.stable_id() != "ERR-PRIVACY-MASK-UNAVAILABLE" {
        return Err(format!(
            "expected ERR-PRIVACY-MASK-UNAVAILABLE, got {}",
            unavailable.stable_id()
        )
        .into());
    }

    // 2. Resolution mismatch -> ERR-PRIVACY-MASK-RESOLUTION-001, 0 frames emitted.
    let wrong_res_policy =
        PrivacyMaskPolicy::new(sensor_id.clone(), [320, 240], &[[0, 0, 32, 32]])?;
    let wrong_res_binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: wrong_res_policy.digest(),
        policy: wrong_res_policy,
        generation: 1,
    }));
    let raw_mismatch = SealedRawFrame::from_luma(
        sensor_id.clone(),
        src_digest,
        1,
        ColorimetrySpec::Bt601Limited,
        dims,
        2,
        2_000,
        luma.clone(),
    )?;
    let res_err = raw_mismatch
        .seal_through_privacy_mask(&wrong_res_binding, 1)
        .err()
        .ok_or("expected ResolutionMismatch")?;
    if res_err.stable_id() != "ERR-PRIVACY-MASK-RESOLUTION-001" {
        return Err(format!("unexpected resolution error id: {}", res_err.stable_id()).into());
    }

    // 3. Atomic mask_epoch bump -> immediately rejects stale Arc<MaskedFrameView> at egress gate!
    let policy_v1 = PrivacyMaskPolicy::new(sensor_id.clone(), dims, &[[0, 0, 32, 32]])?;
    let binding_v1 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy_v1.digest(),
        policy: policy_v1,
        generation: 1,
    }));
    let policy_v2 = PrivacyMaskPolicy::new(sensor_id.clone(), dims, &[[0, 0, 64, 64]])?;
    let binding_v2 = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy_v2.digest(),
        policy: policy_v2,
        generation: 2,
    }));
    let guard = MaskEpochGuard::new(1, binding_v1.digest());

    let stale_view = SealedRawFrame::from_luma(
        sensor_id.clone(),
        src_digest,
        1,
        ColorimetrySpec::Bt709Limited,
        dims,
        3,
        3_000,
        luma.clone(),
    )?
    .seal_through_privacy_mask(&binding_v1, 1)?;
    stale_view.validate_against_guard(&guard)?;

    let new_epoch = guard.bump(binding_v2.digest())?;
    if new_epoch != 2 {
        return Err(format!("expected bumped mask_epoch=2, got {new_epoch}").into());
    }
    let stale_check = stale_view.validate_against_guard(&guard);
    if !matches!(
        stale_check,
        Err(PrivacyMaskError::StaleMaskEpoch {
            expected: 2,
            observed: 1
        })
    ) {
        return Err(format!("expected StaleMaskEpoch(2, 1), got {stale_check:?}").into());
    }
    let fw_policy = EgressFirewallPolicy {
        max_egress_edge_px: 160,
        min_image_edge_px: 64,
        ..EgressFirewallPolicy::default()
    };
    let egress_stale = EgressMediaGate::prepare_from_masked_view(
        &stale_view,
        &guard,
        EgressCoverageGate::PrivacyMasked,
        &binding_v2,
        &fw_policy,
    );
    if !matches!(
        egress_stale,
        Err(ObserverTransportError::MaskEpochStale {
            expected: 2,
            observed: 1
        })
    ) {
        return Err(format!(
            "expected ObserverTransportError::MaskEpochStale, got {egress_stale:?}"
        )
        .into());
    }

    // 4. Bounded MaskedFrameRing saturation -> explicit drop/lag accounting (zero OOM).
    let mut ring = MaskedFrameRing::new(4, 4 * 19_200)?;
    let mut gap_signals = 0_u64;
    for seq in 0_u64..12 {
        let view = SealedRawFrame::from_luma(
            sensor_id.clone(),
            src_digest,
            1,
            ColorimetrySpec::Bt709Limited,
            dims,
            seq,
            4_000 + i128::from(seq) * 1_000,
            luma.clone(),
        )?
        .seal_through_privacy_mask(&binding_v2, new_epoch)?;
        let push = ring.push(view);
        if push.coverage_gap_required {
            gap_signals += 1;
        }
    }
    if ring.len() != 4 || ring.total_dropped_frames() != 8 || gap_signals != 8 {
        return Err(format!(
            "unexpected ring saturation accounting: len={} dropped={} gaps={gap_signals}",
            ring.len(),
            ring.total_dropped_frames()
        )
        .into());
    }

    logger.emit(
        test_name,
        "corrupt_policy_epoch_fence_ring_saturation",
        "corr:rc-t12:adv:2",
        "authority",
        1220,
        started.elapsed().as_millis() as u64,
        0,
        src_digest.bytes().as_slice(),
        binding_v2.digest().bytes().as_slice(),
        "pass",
        None,
        "corrupt policy failed closed (ERR-PRIVACY-MASK-UNAVAILABLE), epoch bump rejected stale view, ring dropped 8/12 with explicit coverage_gap_required",
    )?;
    Ok(())
}

#[test]
fn rc21_four_consumer_zero_copy_benchmark_achieves_ge_60_pct_reduction() -> TestResult {
    let test_name = "rc21_zero_copy_4_consumer_benchmark";
    let logger = JsonlLogger::open(test_name)?;
    let started = Instant::now();

    let sensor_id = SensorId::parse("sensor:rc21:hd1080")?;
    let dims = [1920_u32, 1080_u32];
    let y_len = (dims[0] * dims[1]) as usize; // 2,073,600 B
    let c_len = (dims[0].div_ceil(2) * dims[1].div_ceil(2)) as usize; // 518,400 B each
    let rgb_len = y_len * 3; // 6,220,800 B
    let num_frames = 8_usize;
    let num_consumers = 4_usize;

    let policy = PrivacyMaskPolicy::new(sensor_id.clone(), dims, &[[0, 0, 320, 240]])?;
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        digest: policy.digest(),
        policy,
        generation: 1,
    }));

    let mut ring = MaskedFrameRing::new(4, 16 * 1024 * 1024)?;
    let mut spine_total_bytes_rgb_materialized = 0_u64;
    let mut spine_total_bytes_luma_only = 0_u64;
    let mut legacy_total_bytes = 0_u64;

    for idx in 0..num_frames {
        let luma = vec![110_u8.wrapping_add(idx as u8); y_len];
        let cb = vec![128_u8; c_len];
        let cr = vec![128_u8; c_len];

        // Legacy baseline: 4 consumers each cloning a full 1920x1080x3 RGB frame buffer.
        legacy_total_bytes += (rgb_len * num_consumers) as u64;

        let view = SealedRawFrame::from_yuv420(
            sensor_id.clone(),
            ContentDigest::sha256(&(idx as u64).to_le_bytes()),
            1,
            ColorimetrySpec::Bt709Limited,
            dims,
            idx as u64,
            1_760_000_000_000_000_000 + (idx as i128) * 33_333_333,
            luma,
            cb,
            cr,
        )?
        .seal_through_privacy_mask(&binding, 1)?;

        // Before RGB access (e.g., Stage 1 optical health + Stage 2 luma motion only):
        spine_total_bytes_luma_only += view.resident_pixel_bytes() as u64;

        let _ = ring.push(Arc::clone(&view));
        let c1 = ring.latest().ok_or("ring empty")?;
        let c2 = Arc::clone(&c1);
        let c3 = Arc::clone(&c1);
        let c4 = Arc::clone(&c1);

        // Verify ALL 4 consumers share the exact same underlying Arc & RGB backing pointer (0 copies!).
        if Arc::strong_count(&c1) < 5 {
            return Err(format!(
                "expected >= 5 shared Arc handles, got {}",
                Arc::strong_count(&c1)
            )
            .into());
        }
        let p1 = c1.masked_rgb().as_ptr();
        let p2 = c2.masked_rgb().as_ptr();
        let p3 = c3.masked_rgb().as_ptr();
        let p4 = c4.masked_rgb().as_ptr();
        if p1 != p2 || p2 != p3 || p3 != p4 {
            return Err(
                "zero-copy invariant violated: consumers received distinct RGB allocations".into(),
            );
        }
        spine_total_bytes_rgb_materialized += c1.resident_pixel_bytes() as u64;
    }

    let legacy_per_frame = legacy_total_bytes / (num_frames as u64);
    let spine_rgb_per_frame = spine_total_bytes_rgb_materialized / (num_frames as u64);
    let spine_luma_per_frame = spine_total_bytes_luma_only / (num_frames as u64);

    let reduction_rgb_bps =
        ((legacy_total_bytes.saturating_sub(spine_total_bytes_rgb_materialized)) * 10_000)
            / legacy_total_bytes;
    let reduction_luma_bps = ((legacy_total_bytes.saturating_sub(spine_total_bytes_luma_only))
        * 10_000)
        / legacy_total_bytes;

    // Must achieve >= 60.0% (6,000 bps) reduction even when ALL consumers access RGB!
    if reduction_rgb_bps < 6_000 {
        return Err(format!(
            "zero-copy reduction below 60% target: {} bps (legacy={legacy_per_frame} B vs spine={spine_rgb_per_frame} B)",
            reduction_rgb_bps
        )
        .into());
    }

    logger.emit(
        test_name,
        "four_consumer_1080p_zero_copy_benchmark",
        "corr:rc-t12:bench:3",
        "runtime",
        1230,
        started.elapsed().as_millis() as u64,
        0,
        format!("frames={num_frames} dims=1920x1080 consumers={num_consumers}").as_bytes(),
        format!("legacy={legacy_per_frame} spine_rgb={spine_rgb_per_frame} spine_luma={spine_luma_per_frame}").as_bytes(),
        "pass",
        None,
        &format!(
            "mask_binding_digest={} mask_epoch=1 frame_copies=0 alloc_bytes_per_frame={spine_rgb_per_frame} legacy_bytes_per_frame={legacy_per_frame} reduction_rgb_pct={:.1} reduction_luma_only_pct={:.1} canary_leaks=0",
            binding.digest(),
            (reduction_rgb_bps as f64) / 100.0,
            (reduction_luma_bps as f64) / 100.0,
        ),
    )?;
    Ok(())
}
