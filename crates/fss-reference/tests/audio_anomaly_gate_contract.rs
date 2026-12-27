#![forbid(unsafe_code)]
//! Contract & real FFmpeg-fixture suite for the opt-in pure-Rust G.711 (mu-law/A-law) & AAC-LC
//! audio anomaly energy/spectral gate (`RC-23` / `RC-T16`, `INV-008`).

use std::error::Error;

use fss_core::{ContentDigest, SensorId};
use fss_reference::audio_anomaly_gate::{
    AudioAnomalyClass, AudioAnomalyGate, AudioCodecKind, AudioGateError, AudioGateLimits,
    AudioGateOutcome, AudioOptInCapability, AudioOptInPolicy, g711_alaw_decode_sample,
    g711_mulaw_decode_sample,
};
use fss_reference::ingest::privacy_mask::{
    ColorimetrySpec, MASK_FILL_CHROMA, MASK_FILL_CHROMA_10BIT, MASK_FILL_LUMA,
    MASK_FILL_LUMA_10BIT, MaskBinding, PrivacyMaskPolicy, RetainedMaskPolicy, SealedRawFrame,
};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn inv008_default_policy_hard_off_decodes_zero_bytes_and_emits_zero_features() -> TestResult {
    let site_digest = ContentDigest::sha256(b"site-manifest-default-v1");
    let owner_key = ContentDigest::sha256(b"owner-key-alpha");
    let sensor = SensorId::parse("sensor:front-door-01")?;

    let policy = AudioOptInPolicy::default();
    assert!(
        !policy.audio_enabled,
        "INV-008: audio MUST be hard-off by default"
    );
    assert!(policy.capability.is_none());

    let mut gate = AudioAnomalyGate::new(
        policy,
        site_digest,
        sensor,
        owner_key,
        AudioGateLimits::default(),
    )?;

    // Feed real G.711 mu-law, G.711 A-law, and AAC-LC packets -> 0 bytes decoded, 0 features!
    for &(codec, sr, bytes) in &[
        (
            AudioCodecKind::G711MuLaw,
            8_000u32,
            &include_bytes!("fixtures/audio/siren_2800hz.ulaw")[..],
        ),
        (
            AudioCodecKind::G711ALaw,
            8_000u32,
            &include_bytes!("fixtures/audio/glass_break_hf.alaw")[..],
        ),
        (
            AudioCodecKind::AacLc,
            16_000u32,
            &include_bytes!("fixtures/audio/siren_2800hz.aac")[..],
        ),
    ] {
        let outcome = gate.process_packet(codec, sr, 1_000_000_000, bytes)?;
        assert_eq!(
            outcome,
            AudioGateOutcome::DisabledByDefault {
                audio_bytes_decoded: 0,
                features_emitted: 0,
                raw_pcm_retained_bytes: 0,
            }
        );
    }
    assert_eq!(gate.total_audio_bytes_decoded(), 0);
    assert_eq!(gate.total_descriptors_emitted(), 0);
    assert_eq!(gate.total_raw_pcm_retained_bytes(), 0);
    Ok(())
}

#[test]
fn tampered_or_unscoped_audio_capability_fails_closed_with_zero_bytes_decoded() -> TestResult {
    let site_digest = ContentDigest::sha256(b"site-manifest-optin-v1");
    let owner_key = ContentDigest::sha256(b"owner-key-alpha");
    let wrong_key = ContentDigest::sha256(b"owner-key-attacker");
    let sensor = SensorId::parse("sensor:front-door-01")?;
    let other_sensor = SensorId::parse("sensor:backyard-02")?;

    // 1. Enabled without capability -> CapabilityInvalid
    let mut no_cap_gate = AudioAnomalyGate::new(
        AudioOptInPolicy {
            audio_enabled: true,
            capability: None,
        },
        site_digest,
        sensor.clone(),
        owner_key,
        AudioGateLimits::default(),
    )?;
    assert_eq!(
        no_cap_gate.process_packet(
            AudioCodecKind::G711MuLaw,
            8_000,
            1_000,
            include_bytes!("fixtures/audio/siren_2800hz.ulaw")
        ),
        Err(AudioGateError::CapabilityInvalid)
    );
    assert_eq!(no_cap_gate.total_audio_bytes_decoded(), 0);

    // 2. Signed with wrong key -> CapabilityInvalid
    let bad_sig_cap = AudioOptInCapability::sign(
        site_digest,
        sensor.clone(),
        vec![AudioCodecKind::G711MuLaw],
        false,
        1,
        wrong_key,
    );
    let mut bad_sig_gate = AudioAnomalyGate::new(
        AudioOptInPolicy {
            audio_enabled: true,
            capability: Some(bad_sig_cap),
        },
        site_digest,
        sensor.clone(),
        owner_key,
        AudioGateLimits::default(),
    )?;
    assert_eq!(
        bad_sig_gate.process_packet(
            AudioCodecKind::G711MuLaw,
            8_000,
            1_000,
            include_bytes!("fixtures/audio/siren_2800hz.ulaw")
        ),
        Err(AudioGateError::CapabilityInvalid)
    );
    assert_eq!(bad_sig_gate.total_audio_bytes_decoded(), 0);

    // 3. Valid capability for sensor A cannot be replayed on sensor B or unpermitted codec!
    let scoped_cap = AudioOptInCapability::sign(
        site_digest,
        sensor.clone(),
        vec![AudioCodecKind::G711MuLaw],
        false,
        1,
        owner_key,
    );
    let mut wrong_sensor_gate = AudioAnomalyGate::new(
        AudioOptInPolicy {
            audio_enabled: true,
            capability: Some(scoped_cap.clone()),
        },
        site_digest,
        other_sensor,
        owner_key,
        AudioGateLimits::default(),
    )?;
    assert_eq!(
        wrong_sensor_gate.process_packet(
            AudioCodecKind::G711MuLaw,
            8_000,
            1_000,
            include_bytes!("fixtures/audio/siren_2800hz.ulaw")
        ),
        Err(AudioGateError::CapabilityInvalid)
    );

    let mut codec_scoped_gate = AudioAnomalyGate::new(
        AudioOptInPolicy {
            audio_enabled: true,
            capability: Some(scoped_cap),
        },
        site_digest,
        sensor,
        owner_key,
        AudioGateLimits::default(),
    )?;
    assert_eq!(
        codec_scoped_gate.process_packet(
            AudioCodecKind::AacLc,
            16_000,
            1_000,
            include_bytes!("fixtures/audio/siren_2800hz.aac")
        ),
        Err(AudioGateError::CapabilityInvalid)
    );
    assert_eq!(codec_scoped_gate.total_audio_bytes_decoded(), 0);
    Ok(())
}

#[test]
fn signed_opt_in_g711_and_aac_lc_classify_real_ffmpeg_fixtures_with_zero_pcm_retention()
-> TestResult {
    // Verify G.711 ITU-T boundary codepoints (bit-exact with FFmpeg).
    assert_eq!(g711_mulaw_decode_sample(0xFF), 0);
    assert_eq!(g711_mulaw_decode_sample(0x7F), 0);
    assert_eq!(g711_mulaw_decode_sample(0x00), -32_124);
    assert_eq!(g711_mulaw_decode_sample(0x80), 32_124);
    assert_eq!(g711_alaw_decode_sample(0xD5), 8);
    assert_eq!(g711_alaw_decode_sample(0x55), -8);

    let site_digest = ContentDigest::sha256(b"site-manifest-optin-live");
    let owner_key = ContentDigest::sha256(b"owner-key-live");
    let sensor = SensorId::parse("sensor:porch-cam-01")?;
    let cap = AudioOptInCapability::sign(
        site_digest,
        sensor.clone(),
        vec![
            AudioCodecKind::G711MuLaw,
            AudioCodecKind::G711ALaw,
            AudioCodecKind::AacLc,
        ],
        false,
        3,
        owner_key,
    );
    let mut gate = AudioAnomalyGate::new(
        AudioOptInPolicy {
            audio_enabled: true,
            capability: Some(cap),
        },
        site_digest,
        sensor,
        owner_key,
        AudioGateLimits::default(),
    )?;

    // 1. G.711 mu-law ambient silence -> AmbientNominal
    let AudioGateOutcome::Processed { descriptor: quiet } = gate.process_packet(
        AudioCodecKind::G711MuLaw,
        8_000,
        1_000_000,
        include_bytes!("fixtures/audio/ambient_silence.ulaw"),
    )?
    else {
        return Err("expected Processed for G.711 silence".into());
    };
    assert_eq!(quiet.anomaly_class, AudioAnomalyClass::AmbientNominal);
    assert_eq!(quiet.raw_pcm_retained_bytes, 0);
    assert!(!quiet.may_claim_source_evidence());
    assert!(!quiet.grants_effect_authority());

    // 2. G.711 mu-law 2800 Hz alarm siren -> AlarmSiren
    let AudioGateOutcome::Processed { descriptor: siren } = gate.process_packet(
        AudioCodecKind::G711MuLaw,
        8_000,
        2_000_000,
        include_bytes!("fixtures/audio/siren_2800hz.ulaw"),
    )?
    else {
        return Err("expected Processed for G.711 siren".into());
    };
    assert_eq!(
        siren.anomaly_class,
        AudioAnomalyClass::AlarmSiren,
        "G.711 siren features: centroid={} flatness={} hf={} rms={}",
        siren.spectral_centroid_hz,
        siren.spectral_flatness_ppm,
        siren.high_freq_energy_ratio_ppm,
        siren.rms_dbfs_milli
    );
    assert_eq!(siren.raw_pcm_retained_bytes, 0);

    // 3. G.711 A-law high-frequency broadband burst -> GlassBreak
    let AudioGateOutcome::Processed { descriptor: glass } = gate.process_packet(
        AudioCodecKind::G711ALaw,
        8_000,
        3_000_000,
        include_bytes!("fixtures/audio/glass_break_hf.alaw"),
    )?
    else {
        return Err("expected Processed for G.711 A-law glass break".into());
    };
    assert_eq!(
        glass.anomaly_class,
        AudioAnomalyClass::GlassBreak,
        "G.711 A-law glass features: centroid={} flatness={} hf={} zcr={} rms={}",
        glass.spectral_centroid_hz,
        glass.spectral_flatness_ppm,
        glass.high_freq_energy_ratio_ppm,
        glass.zero_crossing_rate_ppm,
        glass.rms_dbfs_milli
    );
    assert_eq!(glass.raw_pcm_retained_bytes, 0);

    // 4. G.711 mu-law low-frequency impact burst -> ImpactBurst
    let AudioGateOutcome::Processed { descriptor: impact } = gate.process_packet(
        AudioCodecKind::G711MuLaw,
        8_000,
        4_000_000,
        include_bytes!("fixtures/audio/impact_lf.ulaw"),
    )?
    else {
        return Err("expected Processed for G.711 impact".into());
    };
    assert_eq!(
        impact.anomaly_class,
        AudioAnomalyClass::ImpactBurst,
        "G.711 impact features: centroid={} flatness={} hf={} rms={}",
        impact.spectral_centroid_hz,
        impact.spectral_flatness_ppm,
        impact.high_freq_energy_ratio_ppm,
        impact.rms_dbfs_milli
    );

    // 5. Real FFmpeg AAC-LC ADTS: silence -> AmbientNominal, siren -> AlarmSiren, HF burst -> GlassBreak!
    let AudioGateOutcome::Processed {
        descriptor: aac_quiet,
    } = gate.process_packet(
        AudioCodecKind::AacLc,
        16_000,
        5_000_000,
        include_bytes!("fixtures/audio/ambient_silence.aac"),
    )?
    else {
        return Err("expected Processed for AAC-LC silence".into());
    };
    assert_eq!(aac_quiet.anomaly_class, AudioAnomalyClass::AmbientNominal);
    assert_eq!(aac_quiet.raw_pcm_retained_bytes, 0);

    let AudioGateOutcome::Processed {
        descriptor: aac_siren,
    } = gate.process_packet(
        AudioCodecKind::AacLc,
        16_000,
        6_000_000,
        include_bytes!("fixtures/audio/siren_2800hz.aac"),
    )?
    else {
        return Err("expected Processed for AAC-LC siren".into());
    };
    assert_eq!(
        aac_siren.anomaly_class,
        AudioAnomalyClass::AlarmSiren,
        "AAC-LC siren features: centroid={} flatness={} hf={} rms={}",
        aac_siren.spectral_centroid_hz,
        aac_siren.spectral_flatness_ppm,
        aac_siren.high_freq_energy_ratio_ppm,
        aac_siren.rms_dbfs_milli
    );
    assert_eq!(aac_siren.raw_pcm_retained_bytes, 0);

    let AudioGateOutcome::Processed {
        descriptor: aac_glass,
    } = gate.process_packet(
        AudioCodecKind::AacLc,
        16_000,
        7_000_000,
        include_bytes!("fixtures/audio/glass_break_hf.aac"),
    )?
    else {
        return Err("expected Processed for AAC-LC glass break".into());
    };
    assert_eq!(
        aac_glass.anomaly_class,
        AudioAnomalyClass::GlassBreak,
        "AAC-LC glass features: centroid={} flatness={} hf={} rms={}",
        aac_glass.spectral_centroid_hz,
        aac_glass.spectral_flatness_ppm,
        aac_glass.high_freq_energy_ratio_ppm,
        aac_glass.rms_dbfs_milli
    );
    assert_eq!(aac_glass.raw_pcm_retained_bytes, 0);

    // Malformed / truncated AAC ADTS fails closed with zero panic!
    assert_eq!(
        gate.process_packet(
            AudioCodecKind::AacLc,
            16_000,
            8_000_000,
            &[0xFF, 0xF1, 0x00]
        ),
        Err(AudioGateError::MalformedAudio)
    );
    assert_eq!(gate.total_raw_pcm_retained_bytes(), 0);
    assert_eq!(gate.total_descriptors_emitted(), 7);
    Ok(())
}

#[test]
fn h265_main10_picture_seals_directly_into_masked_frame_view_with_simd_rgb() -> TestResult {
    let stream =
        include_bytes!("../../fss-codec-h265/tests/fixtures/decode/main10_ipb_sao_deblock.h265");
    let mut decoder =
        fss_codec_h265::Decoder::new_main10(fss_codec_h265::DecoderLimits::default())?;
    let mut pics = decoder.decode_annex_b(stream)?;
    pics.extend(decoder.finish()?);
    let pic = pics.first().ok_or("missing Main10 picture")?;
    assert_eq!(pic.bit_depth(), 10);
    assert_eq!((pic.width(), pic.height()), (128, 96));

    let sensor = SensorId::parse("sensor:hdr-main10-01")?;
    let policy = PrivacyMaskPolicy::new(sensor.clone(), [128, 96], &[[16, 16, 32, 24]])?;
    let digest = policy.digest();
    let binding = MaskBinding::Policy(Box::new(RetainedMaskPolicy {
        policy,
        digest,
        generation: 1,
    }));

    let sealed = SealedRawFrame::from_h265_picture(
        sensor,
        ContentDigest::sha256(stream),
        1,
        ColorimetrySpec::Bt709Limited,
        0,
        1_000_000_000,
        pic,
    )?;
    let view = sealed.seal_through_privacy_mask(&binding, 1)?;

    // Both 8-bit ML planes AND native 10-bit planes are strictly masked inside [16..48, 16..40]!
    let y8 = view.masked_luma();
    let (cb8, cr8) = view.masked_chroma_420().ok_or("missing 8-bit chroma")?;
    let (y10, cb10, cr10) = view.masked_planes_10bit().ok_or("missing 10-bit planes")?;
    for row in 16..40usize {
        for col in 16..48usize {
            assert_eq!(y8[row * 128 + col], MASK_FILL_LUMA);
            assert_eq!(y10[row * 128 + col], MASK_FILL_LUMA_10BIT);
            let cidx = (row / 2) * 64 + (col / 2);
            assert_eq!(cb8[cidx], MASK_FILL_CHROMA);
            assert_eq!(cr8[cidx], MASK_FILL_CHROMA);
            assert_eq!(cb10[cidx], MASK_FILL_CHROMA_10BIT);
            assert_eq!(cr10[cidx], MASK_FILL_CHROMA_10BIT);
        }
    }
    // SIMD BT.709 RGB cache materializes cleanly and respects MASK_FILL_RGB!
    let rgb = view.masked_rgb();
    assert_eq!(rgb.len(), 128 * 96 * 3);
    for row in 16..40usize {
        for col in 16..48usize {
            let base = (row * 128 + col) * 3;
            assert_eq!(&rgb[base..base + 3], &[16, 16, 16]);
        }
    }
    Ok(())
}
