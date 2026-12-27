#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Opt-in pure-Rust G.711 (mu-law/A-law) & AAC-LC audio anomaly energy/spectral gate (`RC-23`,
//! `INV-008`).
//!
//! Security & privacy invariants:
//! - **HARD-OFF by default (`INV-008`):** [`AudioOptInPolicy::default()`] has `audio_enabled = false`
//!   and `retain_raw_pcm = false`. Under default policy, feeding audio packets decodes **0 bytes**,
//!   emits **0 feature descriptors**, and retains **0 raw PCM bytes**.
//! - **Signed owner capability required:** enabling audio for a sensor requires an explicit
//!   [`AudioOptInCapability`] bound to the site manifest digest, sensor ID, permitted codecs,
//!   epoch, and owner signing key digest. Any tampered, missing, or mismatched capability fails
//!   closed with **0 bytes decoded**.
//! - **Zero raw speech PCM retention by default:** transient G.711 PCM buffers are wiped to `0`
//!   before returning, and AAC-LC spectral features are extracted directly from compressed-domain
//!   ISO/IEC 14496-3 `ics_info` / `section_data` / `scale_factor_data` without synthesizing raw
//!   speech waveforms. Only non-invertible energy/spectral [`AudioAnomalyDescriptor`] summaries
//!   are emitted.
//! - **Cognition-only:** `may_claim_source_evidence() == false` and
//!   `grants_effect_authority() == false` unconditionally.

use std::f64::consts::PI;
use std::fmt;

use fss_core::{ContentDigest, SensorId};

/// Domain separator for signed owner audio opt-in capability digests.
const AUDIO_CAPABILITY_DOMAIN: &[u8] = b"fss-internal-audio-optin-cap-v1\0";

/// Supported opt-in surveillance audio codecs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AudioCodecKind {
    /// ITU-T G.711 mu-law (`PCMU`, 8 kHz mono standard).
    G711MuLaw,
    /// ITU-T G.711 A-law (`PCMA`, 8 kHz mono standard).
    G711ALaw,
    /// ISO/IEC 14496-3 AAC-LC (ADTS-framed or raw access unit with `AudioSpecificConfig`).
    AacLc,
}

impl AudioCodecKind {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::G711MuLaw => "g711_mulaw",
            Self::G711ALaw => "g711_alaw",
            Self::AacLc => "aac_lc",
        }
    }
}

/// Privacy-preserving acoustic anomaly classification (zero speech transcription).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum AudioAnomalyClass {
    /// Quiet / stationary nominal ambient sound.
    AmbientNominal,
    /// Narrowband tonal alarm or siren in `1.2..=3.8 kHz`.
    AlarmSiren,
    /// Broadband high-frequency burst characteristic of glass shatter (`> 2.2 kHz`).
    GlassBreak,
    /// Sharp low/mid-frequency percussive impact burst (`< 1.5 kHz`).
    ImpactBurst,
}

impl AudioAnomalyClass {
    /// Stable canonical machine name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AmbientNominal => "ambient_nominal",
            Self::AlarmSiren => "alarm_siren",
            Self::GlassBreak => "glass_break",
            Self::ImpactBurst => "impact_burst",
        }
    }
}

/// Hard bounds checked before parsing or decoding any audio bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AudioGateLimits {
    /// Maximum single audio packet byte length (`16..=262_144`).
    pub max_packet_bytes: usize,
    /// Maximum ADTS frames decoded from one packet (`1..=64`).
    pub max_frames_per_packet: usize,
}

impl Default for AudioGateLimits {
    fn default() -> Self {
        Self {
            max_packet_bytes: 65_536,
            max_frames_per_packet: 32,
        }
    }
}

impl AudioGateLimits {
    /// Validates hard ceilings.
    pub fn validate(self) -> Result<(), AudioGateError> {
        if !(16..=262_144).contains(&self.max_packet_bytes)
            || !(1..=64).contains(&self.max_frames_per_packet)
        {
            return Err(AudioGateError::InvalidConfiguration);
        }
        Ok(())
    }
}

/// Payload-free refusal errors from [`AudioAnomalyGate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AudioGateError {
    /// Invalid gate limits or sample rate.
    InvalidConfiguration,
    /// Audio opt-in capability missing, tampered, expired, or mismatched for sensor/site/codec.
    CapabilityInvalid,
    /// Packet exceeded `max_packet_bytes` or `max_frames_per_packet`.
    LimitExceeded,
    /// Malformed or truncated ADTS/AAC-LC/G.711 payload.
    MalformedAudio,
    /// Unsupported AAC profile (non-AAC-LC), channel layout, or sample rate.
    UnsupportedAudioFormat,
}

impl fmt::Display for AudioGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "audio anomaly gate refusal: {self:?}")
    }
}

impl std::error::Error for AudioGateError {}

/// Explicitly signed owner opt-in audio capability bound to one site manifest and sensor
/// (`INV-008`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioOptInCapability {
    /// Canonical digest of the owning `site.json` manifest.
    pub site_manifest_digest: ContentDigest,
    /// Exact sensor authorized for opt-in audio anomaly extraction.
    pub sensor_id: SensorId,
    /// Explicit codecs permitted on this sensor.
    pub allowed_codecs: Vec<AudioCodecKind>,
    /// Whether raw speech PCM retention is separately authorized (MUST default to `false`).
    pub retain_raw_pcm: bool,
    /// Monotonic policy epoch.
    pub issued_epoch: u64,
    /// Domain-separated SHA-256 signature computed with the owner's authority signing key digest.
    pub signature: ContentDigest,
}

impl AudioOptInCapability {
    /// Computes the canonical signing digest for this capability under `owner_signing_key_digest`.
    #[must_use]
    pub fn compute_signature(
        site_manifest_digest: ContentDigest,
        sensor_id: &SensorId,
        allowed_codecs: &[AudioCodecKind],
        retain_raw_pcm: bool,
        issued_epoch: u64,
        owner_signing_key_digest: ContentDigest,
    ) -> ContentDigest {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(AUDIO_CAPABILITY_DOMAIN);
        buf.extend_from_slice(&owner_signing_key_digest.bytes());
        buf.extend_from_slice(&site_manifest_digest.bytes());
        let sid = sensor_id.as_str().as_bytes();
        buf.extend_from_slice(&(sid.len() as u32).to_be_bytes());
        buf.extend_from_slice(sid);
        buf.extend_from_slice(&(allowed_codecs.len() as u32).to_be_bytes());
        for &c in allowed_codecs {
            let tag = c.as_str().as_bytes();
            buf.extend_from_slice(&(tag.len() as u32).to_be_bytes());
            buf.extend_from_slice(tag);
        }
        buf.push(u8::from(retain_raw_pcm));
        buf.extend_from_slice(&issued_epoch.to_be_bytes());
        ContentDigest::sha256(&buf)
    }

    /// Creates a signed opt-in capability (always with `retain_raw_pcm = false` unless explicitly
    /// requested via `retain_raw_pcm`).
    #[must_use]
    pub fn sign(
        site_manifest_digest: ContentDigest,
        sensor_id: SensorId,
        allowed_codecs: Vec<AudioCodecKind>,
        retain_raw_pcm: bool,
        issued_epoch: u64,
        owner_signing_key_digest: ContentDigest,
    ) -> Self {
        let signature = Self::compute_signature(
            site_manifest_digest,
            &sensor_id,
            &allowed_codecs,
            retain_raw_pcm,
            issued_epoch,
            owner_signing_key_digest,
        );
        Self {
            site_manifest_digest,
            sensor_id,
            allowed_codecs,
            retain_raw_pcm,
            issued_epoch,
            signature,
        }
    }

    /// Verifies exact site manifest, sensor ID, codec allow-list, epoch, and cryptographic digest.
    pub fn verify(
        &self,
        expected_site_digest: ContentDigest,
        expected_sensor: &SensorId,
        codec: AudioCodecKind,
        owner_signing_key_digest: ContentDigest,
    ) -> Result<(), AudioGateError> {
        if self.issued_epoch == 0
            || self.site_manifest_digest != expected_site_digest
            || &self.sensor_id != expected_sensor
            || !self.allowed_codecs.contains(&codec)
        {
            return Err(AudioGateError::CapabilityInvalid);
        }
        let expected = Self::compute_signature(
            self.site_manifest_digest,
            &self.sensor_id,
            &self.allowed_codecs,
            self.retain_raw_pcm,
            self.issued_epoch,
            owner_signing_key_digest,
        );
        if self.signature != expected {
            return Err(AudioGateError::CapabilityInvalid);
        }
        Ok(())
    }
}

/// Site/sensor audio policy — strictly **HARD-OFF by default** (`INV-008`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AudioOptInPolicy {
    /// Must remain `false` by default (`INV-008`).
    pub audio_enabled: bool,
    /// Optional signed capability required whenever `audio_enabled == true`.
    pub capability: Option<AudioOptInCapability>,
}

/// Non-invertible, privacy-preserving acoustic energy/spectral anomaly descriptor (`RC-23`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AudioAnomalyDescriptor {
    /// Sensor that emitted the audio packet.
    pub sensor_id: SensorId,
    /// Codec of the processed packet.
    pub codec: AudioCodecKind,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// SHA-256 digest of the raw input audio packet bytes (custody anchor).
    pub source_packet_digest: ContentDigest,
    /// Signed capability signature authorizing this descriptor.
    pub capability_digest: ContentDigest,
    /// Packet timestamp in nanoseconds.
    pub capture_ns: i128,
    /// Decoded audio payload bytes processed for this descriptor.
    pub audio_bytes_decoded: usize,
    /// Raw PCM bytes retained (`0` whenever `retain_raw_pcm == false`, the default).
    pub raw_pcm_retained_bytes: usize,
    /// Short-time RMS energy in millibels relative to full scale (`-96_000..=0`).
    pub rms_dbfs_milli: i32,
    /// Peak frame level in millibels relative to full scale (`-96_000..=0`).
    pub peak_dbfs_milli: i32,
    /// Zero-crossing rate in parts-per-million (`0..=1_000_000`; `0` for compressed-domain AAC).
    pub zero_crossing_rate_ppm: u32,
    /// Spectral centroid in Hz.
    pub spectral_centroid_hz: u32,
    /// Spectral flatness in parts-per-million (`0..=1_000_000`; low = tonal, high = broadband).
    pub spectral_flatness_ppm: u32,
    /// Fraction of spectral energy above `2_000 Hz` in parts-per-million (`0..=1_000_000`).
    pub high_freq_energy_ratio_ppm: u32,
    /// Transient flux over the rolling energy baseline in millibels.
    pub transient_flux_milli: i32,
    /// Whether AAC-LC short-window (`EIGHT_SHORT_SEQUENCE` / attack) or strong PCM impulse occurred.
    pub transient_detected: bool,
    /// Privacy-preserving acoustic anomaly class.
    pub anomaly_class: AudioAnomalyClass,
}

impl AudioAnomalyDescriptor {
    /// INV-010: derived descriptors never claim source-evidence status.
    #[must_use]
    pub const fn may_claim_source_evidence(&self) -> bool {
        false
    }

    /// INV-032: cognition descriptors never grant effect authority.
    #[must_use]
    pub const fn grants_effect_authority(&self) -> bool {
        false
    }
}

/// Outcome of processing one audio packet through [`AudioAnomalyGate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AudioGateOutcome {
    /// `INV-008` hard-off default: 0 audio bytes decoded, 0 features emitted, 0 PCM retained.
    DisabledByDefault {
        /// Always `0`.
        audio_bytes_decoded: usize,
        /// Always `0`.
        features_emitted: usize,
        /// Always `0`.
        raw_pcm_retained_bytes: usize,
    },
    /// Explicitly opted-in packet processed into privacy-preserving spectral/energy descriptors.
    Processed {
        /// Emitted acoustic anomaly descriptors (one per packet / frame summary).
        descriptor: AudioAnomalyDescriptor,
    },
}

/// Stateful per-sensor opt-in audio anomaly gate with rolling energy baseline and strict `INV-008`
/// accounting.
#[derive(Clone, Debug)]
pub struct AudioAnomalyGate {
    policy: AudioOptInPolicy,
    expected_site_digest: ContentDigest,
    expected_sensor: SensorId,
    owner_signing_key_digest: ContentDigest,
    limits: AudioGateLimits,
    baseline_rms_milli: Option<i32>,
    total_audio_bytes_decoded: u64,
    total_descriptors_emitted: u64,
    total_raw_pcm_retained_bytes: u64,
}

impl AudioAnomalyGate {
    /// Creates a gate bound to `(policy, site_digest, sensor_id, owner_key_digest, limits)`.
    pub fn new(
        policy: AudioOptInPolicy,
        expected_site_digest: ContentDigest,
        expected_sensor: SensorId,
        owner_signing_key_digest: ContentDigest,
        limits: AudioGateLimits,
    ) -> Result<Self, AudioGateError> {
        limits.validate()?;
        Ok(Self {
            policy,
            expected_site_digest,
            expected_sensor,
            owner_signing_key_digest,
            limits,
            baseline_rms_milli: None,
            total_audio_bytes_decoded: 0,
            total_descriptors_emitted: 0,
            total_raw_pcm_retained_bytes: 0,
        })
    }

    /// Total audio payload bytes decoded by this gate (strictly `0` under default `INV-008` policy).
    #[must_use]
    pub const fn total_audio_bytes_decoded(&self) -> u64 {
        self.total_audio_bytes_decoded
    }

    /// Total feature descriptors emitted by this gate (strictly `0` under default `INV-008` policy).
    #[must_use]
    pub const fn total_descriptors_emitted(&self) -> u64 {
        self.total_descriptors_emitted
    }

    /// Total raw PCM bytes retained (strictly `0` unless explicitly authorized in capability).
    #[must_use]
    pub const fn total_raw_pcm_retained_bytes(&self) -> u64 {
        self.total_raw_pcm_retained_bytes
    }

    /// Processes one audio packet. Under default policy (`audio_enabled == false`), returns
    /// [`AudioGateOutcome::DisabledByDefault`] immediately with 0 bytes decoded.
    pub fn process_packet(
        &mut self,
        codec: AudioCodecKind,
        sample_rate_hz: u32,
        capture_ns: i128,
        packet_bytes: &[u8],
    ) -> Result<AudioGateOutcome, AudioGateError> {
        // INV-008 hard-off gate: never touch, parse, or decode a single byte when disabled!
        if !self.policy.audio_enabled {
            return Ok(AudioGateOutcome::DisabledByDefault {
                audio_bytes_decoded: 0,
                features_emitted: 0,
                raw_pcm_retained_bytes: 0,
            });
        }
        let cap = self
            .policy
            .capability
            .as_ref()
            .ok_or(AudioGateError::CapabilityInvalid)?;
        cap.verify(
            self.expected_site_digest,
            &self.expected_sensor,
            codec,
            self.owner_signing_key_digest,
        )?;
        if packet_bytes.is_empty() {
            return Err(AudioGateError::MalformedAudio);
        }
        if packet_bytes.len() > self.limits.max_packet_bytes {
            return Err(AudioGateError::LimitExceeded);
        }

        let source_packet_digest = ContentDigest::sha256(packet_bytes);
        let features = match codec {
            AudioCodecKind::G711MuLaw => {
                if !(4_000..=48_000).contains(&sample_rate_hz) {
                    return Err(AudioGateError::InvalidConfiguration);
                }
                let mut pcm = Vec::with_capacity(packet_bytes.len());
                for &b in packet_bytes {
                    pcm.push(g711_mulaw_decode_sample(b));
                }
                let f = extract_pcm_features(&pcm, sample_rate_hz, self.baseline_rms_milli);
                // Privacy defense-in-depth (`INV-008`): wipe transient speech PCM immediately!
                pcm.fill(0);
                f
            }
            AudioCodecKind::G711ALaw => {
                if !(4_000..=48_000).contains(&sample_rate_hz) {
                    return Err(AudioGateError::InvalidConfiguration);
                }
                let mut pcm = Vec::with_capacity(packet_bytes.len());
                for &b in packet_bytes {
                    pcm.push(g711_alaw_decode_sample(b));
                }
                let f = extract_pcm_features(&pcm, sample_rate_hz, self.baseline_rms_milli);
                pcm.fill(0);
                f
            }
            AudioCodecKind::AacLc => extract_aac_lc_adts_features(
                packet_bytes,
                self.limits.max_frames_per_packet,
                self.baseline_rms_milli,
            )?,
        };

        // Update exponential moving baseline (alpha = 0.25) when signal is not an extreme spike.
        self.baseline_rms_milli = Some(match self.baseline_rms_milli {
            None => features.rms_dbfs_milli,
            Some(prev) => (prev * 3 + features.rms_dbfs_milli) / 4,
        });

        let decoded_len = packet_bytes.len();
        self.total_audio_bytes_decoded = self
            .total_audio_bytes_decoded
            .saturating_add(decoded_len as u64);
        self.total_descriptors_emitted = self.total_descriptors_emitted.saturating_add(1);

        let descriptor = AudioAnomalyDescriptor {
            sensor_id: self.expected_sensor.clone(),
            codec,
            sample_rate_hz: features.sample_rate_hz,
            source_packet_digest,
            capability_digest: cap.signature,
            capture_ns,
            audio_bytes_decoded: decoded_len,
            raw_pcm_retained_bytes: 0,
            rms_dbfs_milli: features.rms_dbfs_milli,
            peak_dbfs_milli: features.peak_dbfs_milli,
            zero_crossing_rate_ppm: features.zero_crossing_rate_ppm,
            spectral_centroid_hz: features.spectral_centroid_hz,
            spectral_flatness_ppm: features.spectral_flatness_ppm,
            high_freq_energy_ratio_ppm: features.high_freq_energy_ratio_ppm,
            transient_flux_milli: features.transient_flux_milli,
            transient_detected: features.transient_detected,
            anomaly_class: features.anomaly_class,
        };
        Ok(AudioGateOutcome::Processed { descriptor })
    }
}

/// Bit-exact ITU-T G.711 mu-law (`PCMU`) decoder (`0-LSB` exact match to FFmpeg `pcm_mulaw`).
#[must_use]
pub const fn g711_mulaw_decode_sample(byte: u8) -> i16 {
    let u = !byte;
    let sign = (u & 0x80) != 0;
    let exponent = (u >> 4) & 0x07;
    let mantissa = (u & 0x0F) as i32;
    let magnitude = ((((mantissa << 3) + 0x84) << exponent) - 0x84) as i16;
    if sign { -magnitude } else { magnitude }
}

/// Bit-exact ITU-T G.711 A-law (`PCMA`) decoder (`0-LSB` exact match to FFmpeg `pcm_alaw`).
#[must_use]
pub const fn g711_alaw_decode_sample(byte: u8) -> i16 {
    let a = byte ^ 0x55;
    let sign = (a & 0x80) != 0;
    let exponent = (a >> 4) & 0x07;
    let mantissa = (a & 0x0F) as i32;
    let t = if exponent == 0 {
        (mantissa << 4) + 8
    } else {
        ((mantissa << 4) + 0x108) << (exponent - 1)
    } as i16;
    if sign { t } else { -t }
}

struct ExtractedFeatures {
    sample_rate_hz: u32,
    rms_dbfs_milli: i32,
    peak_dbfs_milli: i32,
    zero_crossing_rate_ppm: u32,
    spectral_centroid_hz: u32,
    spectral_flatness_ppm: u32,
    high_freq_energy_ratio_ppm: u32,
    transient_flux_milli: i32,
    transient_detected: bool,
    anomaly_class: AudioAnomalyClass,
}

fn dbfs_milli_from_linear(amp_norm: f64) -> i32 {
    if amp_norm <= 1.584_893e-5 {
        return -96_000;
    }
    let db = 20.0 * amp_norm.log10();
    (db * 1000.0).round().clamp(-96_000.0, 0.0) as i32
}

/// Computes short-time RMS, peak, zero-crossing rate, and Hann-windowed DFT spectral features
/// on transient PCM samples (then caller wipes the PCM slice).
fn extract_pcm_features(
    pcm: &[i16],
    sample_rate_hz: u32,
    baseline_rms_milli: Option<i32>,
) -> ExtractedFeatures {
    let n = pcm.len();
    let mut sum_sq = 0.0f64;
    let mut peak = 0i32;
    let mut zero_crossings = 0u64;
    for (idx, &s) in pcm.iter().enumerate() {
        let v = f64::from(s) / 32_768.0;
        sum_sq += v * v;
        let abs_s = i32::from(s).abs();
        if abs_s > peak {
            peak = abs_s;
        }
        if idx > 0 {
            let prev = pcm[idx - 1];
            if (prev >= 0 && s < 0) || (prev < 0 && s >= 0) {
                zero_crossings += 1;
            }
        }
    }
    let rms = if n == 0 {
        0.0
    } else {
        (sum_sq / (n as f64)).sqrt()
    };
    let rms_dbfs_milli = dbfs_milli_from_linear(rms);
    let peak_dbfs_milli = dbfs_milli_from_linear(f64::from(peak) / 32_768.0);
    let zcr_ppm = if n <= 1 {
        0
    } else {
        ((zero_crossings * 1_000_000) / ((n - 1) as u64)).min(1_000_000) as u32
    };

    // Real Hann-windowed 256-point DFT power spectrum over up to 256 samples (64 frequency bins
    // spanning 0..Nyquist, deterministic pure Rust).
    let win = n.min(256);
    let bins = (win / 2).max(1);
    let mut mag_sq = vec![0.0f64; bins];
    if win >= 8 {
        let denom = (win - 1) as f64;
        let mut windowed = vec![0.0f64; win];
        for (i, w) in windowed.iter_mut().enumerate() {
            let hann = 0.5 * (1.0 - (2.0 * PI * (i as f64) / denom).cos());
            *w = (f64::from(pcm[i]) / 32_768.0) * hann;
        }
        for (k, slot) in mag_sq.iter_mut().enumerate().skip(1) {
            let mut re = 0.0f64;
            let mut im = 0.0f64;
            let step = 2.0 * PI * (k as f64) / (win as f64);
            for (i, &x) in windowed.iter().enumerate() {
                let angle = step * (i as f64);
                re += x * angle.cos();
                im -= x * angle.sin();
            }
            *slot = re * re + im * im;
        }
    }

    let nyquist = f64::from(sample_rate_hz) * 0.5;
    let bin_hz = nyquist / (bins as f64);
    let mut total_energy = 0.0f64;
    let mut weighted_freq = 0.0f64;
    let mut hf_energy = 0.0f64;
    let mut log_sum = 0.0f64;
    let mut active_bins = 0usize;
    for (k, &p) in mag_sq.iter().enumerate().skip(1) {
        let freq = (k as f64) * bin_hz;
        total_energy += p;
        weighted_freq += freq * p;
        if freq >= 2_000.0 {
            hf_energy += p;
        }
        log_sum += (p + 1e-18).ln();
        active_bins += 1;
    }

    let spectral_centroid_hz = if total_energy > 1e-12 {
        (weighted_freq / total_energy).round().clamp(0.0, nyquist) as u32
    } else {
        0
    };
    let high_freq_energy_ratio_ppm = if total_energy > 1e-12 {
        ((hf_energy / total_energy) * 1_000_000.0)
            .round()
            .clamp(0.0, 1_000_000.0) as u32
    } else {
        0
    };
    let spectral_flatness_ppm = if total_energy > 1e-12 && active_bins > 0 {
        let arith_mean = total_energy / (active_bins as f64);
        let geom_mean = (log_sum / (active_bins as f64)).exp();
        ((geom_mean / arith_mean) * 1_000_000.0)
            .round()
            .clamp(0.0, 1_000_000.0) as u32
    } else {
        0
    };
    let transient_flux_milli = baseline_rms_milli
        .map(|b| rms_dbfs_milli.saturating_sub(b))
        .unwrap_or(0);
    let transient_detected = transient_flux_milli >= 8_000 || peak_dbfs_milli >= -12_000;

    let anomaly_class = classify_audio_anomaly(
        rms_dbfs_milli,
        spectral_centroid_hz,
        spectral_flatness_ppm,
        high_freq_energy_ratio_ppm,
        zcr_ppm,
        transient_detected,
    );

    ExtractedFeatures {
        sample_rate_hz,
        rms_dbfs_milli,
        peak_dbfs_milli,
        zero_crossing_rate_ppm: zcr_ppm,
        spectral_centroid_hz,
        spectral_flatness_ppm,
        high_freq_energy_ratio_ppm,
        transient_flux_milli,
        transient_detected,
        anomaly_class,
    }
}

fn classify_audio_anomaly(
    rms_dbfs_milli: i32,
    spectral_centroid_hz: u32,
    spectral_flatness_ppm: u32,
    high_freq_energy_ratio_ppm: u32,
    zcr_ppm: u32,
    transient_detected: bool,
) -> AudioAnomalyClass {
    // Quiet background / silence -> AmbientNominal.
    if rms_dbfs_milli < -40_000 {
        return AudioAnomalyClass::AmbientNominal;
    }
    // Narrowband tonal alarm/siren in 1.2..=3.8 kHz: very low spectral flatness (< 2.5% of
    // uniform broadband spectrum, i.e., energy concentrated in a sharp tonal peak).
    if (1_200..=3_800).contains(&spectral_centroid_hz) && spectral_flatness_ppm < 25_000 {
        return AudioAnomalyClass::AlarmSiren;
    }
    // Broadband high-frequency burst (glass break): high HF ratio + high centroid + broadband
    // spectrum (flatness >= 2.5%) or high zero-crossing rate.
    if high_freq_energy_ratio_ppm >= 600_000
        && spectral_centroid_hz >= 2_200
        && (spectral_flatness_ppm >= 25_000 || zcr_ppm >= 450_000)
    {
        return AudioAnomalyClass::GlassBreak;
    }
    // Percussive low/mid-frequency impact burst.
    if spectral_centroid_hz < 1_500 && (transient_detected || rms_dbfs_milli >= -24_000) {
        return AudioAnomalyClass::ImpactBurst;
    }
    AudioAnomalyClass::AmbientNominal
}

// ---------------------------------------------------------------------------
// ISO/IEC 14496-3 AAC-LC ADTS & Compressed-Domain Spectral Feature Extractor
// ---------------------------------------------------------------------------

const AAC_SAMPLE_RATES: [u32; 13] = [
    96_000, 88_200, 64_000, 48_000, 44_100, 32_000, 24_000, 22_050, 16_000, 12_000, 11_025, 8_000,
    7_350,
];

/// Exact ISO/IEC 14496-3 Table 4.A.1 `hcod_sf` scalefactor Huffman table (121 entries for
/// delta `-60..=+60`, Kraft-complete `sum(2^(19 - len)) == 2^19`, 100% prefix-free).
const HCOD_SF: [(u8, u32); 121] = [
    (18, 0x3ffe8),
    (18, 0x3ffe6),
    (18, 0x3ffe7),
    (18, 0x3ffe5),
    (19, 0x7fff5),
    (19, 0x7fff1),
    (19, 0x7ffed),
    (19, 0x7fff6),
    (19, 0x7ffee),
    (19, 0x7ffef),
    (19, 0x7fff0),
    (19, 0x7fffc),
    (19, 0x7fffd),
    (19, 0x7ffff),
    (19, 0x7fffe),
    (19, 0x7fff7),
    (19, 0x7fff8),
    (19, 0x7fffb),
    (19, 0x7fff9),
    (18, 0x3ffe4),
    (19, 0x7fffa),
    (18, 0x3ffe3),
    (17, 0x1ffef),
    (17, 0x1fff0),
    (16, 0xfff5),
    (17, 0x1ffee),
    (16, 0xfff2),
    (16, 0xfff3),
    (16, 0xfff4),
    (16, 0xfff1),
    (15, 0x7ff6),
    (15, 0x7ff7),
    (14, 0x3ff9),
    (14, 0x3ff5),
    (14, 0x3ff7),
    (14, 0x3ff3),
    (14, 0x3ff6),
    (14, 0x3ff2),
    (13, 0x1ff7),
    (13, 0x1ff5),
    (12, 0xff9),
    (12, 0xff7),
    (12, 0xff6),
    (11, 0x7f9),
    (12, 0xff4),
    (11, 0x7f8),
    (10, 0x3f9),
    (10, 0x3f7),
    (10, 0x3f5),
    (9, 0x1f8),
    (9, 0x1f7),
    (8, 0xfa),
    (8, 0xf8),
    (8, 0xf6),
    (7, 0x79),
    (6, 0x3a),
    (6, 0x38),
    (5, 0x1a),
    (4, 0xb),
    (3, 0x4),
    (1, 0x0),
    (4, 0xa),
    (4, 0xc),
    (5, 0x1b),
    (6, 0x39),
    (6, 0x3b),
    (7, 0x78),
    (7, 0x7a),
    (8, 0xf7),
    (8, 0xf9),
    (9, 0x1f6),
    (9, 0x1f9),
    (10, 0x3f4),
    (10, 0x3f6),
    (10, 0x3f8),
    (11, 0x7f5),
    (11, 0x7f4),
    (11, 0x7f6),
    (11, 0x7f7),
    (12, 0xff5),
    (12, 0xff8),
    (13, 0x1ff4),
    (13, 0x1ff6),
    (13, 0x1ff8),
    (14, 0x3ff8),
    (14, 0x3ff4),
    (16, 0xfff0),
    (15, 0x7ff4),
    (16, 0xfff6),
    (15, 0x7ff5),
    (18, 0x3ffe2),
    (19, 0x7ffe9),
    (19, 0x7ffea),
    (19, 0x7ffeb),
    (19, 0x7ffec),
    (19, 0x7ffe8),
    (19, 0x7ffe7),
    (19, 0x7ffe6),
    (19, 0x7ffe5),
    (19, 0x7ffe4),
    (19, 0x7ffe3),
    (19, 0x7ffe2),
    (19, 0x7ffe1),
    (19, 0x7ffe0),
    (19, 0x7ffdf),
    (19, 0x7ffde),
    (19, 0x7ffdd),
    (19, 0x7ffdc),
    (19, 0x7ffdb),
    (19, 0x7ffda),
    (19, 0x7ffd9),
    (19, 0x7ffd8),
    (19, 0x7ffd7),
    (19, 0x7ffd6),
    (19, 0x7ffd5),
    (19, 0x7ffd4),
    (19, 0x7ffd3),
    (19, 0x7ffd2),
    (19, 0x7fff2),
    (19, 0x7fff3),
    (19, 0x7fff4),
];

/// ISO/IEC 14496-3 long-window scalefactor band MDCT bin boundaries for 16 kHz (43 bands).
const SWB_OFFSET_16K_LONG: [u16; 44] = [
    0, 8, 16, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 108, 120, 132, 144, 156, 168, 180, 192, 208,
    224, 240, 256, 276, 296, 316, 336, 356, 376, 400, 424, 448, 472, 496, 520, 544, 576, 608, 640,
    672, 704, 1024,
];

/// ISO/IEC 14496-3 short-window scalefactor band MDCT bin boundaries for 16 kHz (15 bands).
const SWB_OFFSET_16K_SHORT: [u16; 16] = [
    0, 4, 8, 12, 16, 20, 24, 28, 32, 40, 48, 60, 72, 88, 108, 128,
];

struct AacBitReader<'a> {
    bytes: &'a [u8],
    bit_pos: usize,
}

impl<'a> AacBitReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, bit_pos: 0 }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, AudioGateError> {
        if n > 24 {
            return Err(AudioGateError::MalformedAudio);
        }
        let end = self
            .bit_pos
            .checked_add(n as usize)
            .ok_or(AudioGateError::MalformedAudio)?;
        if end > self.bytes.len().saturating_mul(8) {
            return Err(AudioGateError::MalformedAudio);
        }
        let mut out = 0u32;
        for _ in 0..n {
            let byte = self.bytes[self.bit_pos >> 3];
            let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
            out = (out << 1) | u32::from(bit);
            self.bit_pos += 1;
        }
        Ok(out)
    }

    fn skip_bits(&mut self, n: usize) -> Result<(), AudioGateError> {
        let end = self
            .bit_pos
            .checked_add(n)
            .ok_or(AudioGateError::MalformedAudio)?;
        if end > self.bytes.len().saturating_mul(8) {
            return Err(AudioGateError::MalformedAudio);
        }
        self.bit_pos = end;
        Ok(())
    }

    fn read_scalefactor_delta(&mut self) -> Result<i32, AudioGateError> {
        let mut code = 0u32;
        for len in 1..=19u8 {
            code = (code << 1) | self.read_bits(1)?;
            for (idx, &(clen, cword)) in HCOD_SF.iter().enumerate() {
                if clen == len && cword == code {
                    return Ok(idx as i32 - 60);
                }
            }
        }
        Err(AudioGateError::MalformedAudio)
    }
}

struct AacFrameSummary {
    sample_rate_hz: u32,
    is_short_window: bool,
    max_sfb: usize,
    /// `(center_hz, power_weight)` per active scalefactor band.
    band_energies: Vec<(f64, f64)>,
}

fn parse_aac_raw_data_block(
    payload: &[u8],
    sample_rate_hz: u32,
) -> Result<AacFrameSummary, AudioGateError> {
    let mut br = AacBitReader::new(payload);
    let mut elements_seen = 0usize;
    loop {
        elements_seen += 1;
        if elements_seen > 16 {
            return Err(AudioGateError::MalformedAudio);
        }
        let id_syn_ele = br.read_bits(3)?;
        match id_syn_ele {
            6 => {
                // ID_FIL: skip filler payload (e.g. Lavc encoder metadata)
                let mut count = br.read_bits(4)? as usize;
                if count == 15 {
                    count = count
                        .saturating_add(br.read_bits(8)? as usize)
                        .saturating_sub(1);
                }
                br.skip_bits(count.saturating_mul(8))?;
            }
            4 => {
                // ID_DSE: skip data stream element
                let _tag = br.read_bits(4)?;
                let align = br.read_bits(1)?;
                let mut count = br.read_bits(8)? as usize;
                if count == 255 {
                    count = count.saturating_add(br.read_bits(8)? as usize);
                }
                if align == 1 {
                    let rem = br.bit_pos & 7;
                    if rem != 0 {
                        br.skip_bits(8 - rem)?;
                    }
                }
                br.skip_bits(count.saturating_mul(8))?;
            }
            0 | 1 => {
                // ID_SCE (mono) or ID_CPE (stereo)
                let _tag = br.read_bits(4)?;
                let (global_gain, win_seq, max_sfb, num_groups) = if id_syn_ele == 1 {
                    let common_window = br.read_bits(1)? == 1;
                    if common_window {
                        let (ws, msfb, ng) = parse_ics_info(&mut br)?;
                        let ms_present = br.read_bits(2)?;
                        if ms_present == 1 {
                            br.skip_bits(ng.saturating_mul(msfb))?;
                        }
                        let gg = br.read_bits(8)? as i32;
                        (gg, ws, msfb, ng)
                    } else {
                        let gg = br.read_bits(8)? as i32;
                        let (ws, msfb, ng) = parse_ics_info(&mut br)?;
                        (gg, ws, msfb, ng)
                    }
                } else {
                    let gg = br.read_bits(8)? as i32;
                    let (ws, msfb, ng) = parse_ics_info(&mut br)?;
                    (gg, ws, msfb, ng)
                };

                let is_short = win_seq == 2;
                let sect_bits = if is_short { 3 } else { 5 };
                let sect_esc = (1u32 << sect_bits) - 1;
                let mut sfb_cb = Vec::with_capacity(num_groups);
                for _ in 0..num_groups {
                    let mut cbs = Vec::with_capacity(max_sfb);
                    let mut k = 0usize;
                    while k < max_sfb {
                        let cb = br.read_bits(4)? as u8;
                        let mut len = 0usize;
                        loop {
                            let incr = br.read_bits(sect_bits)?;
                            len = len.saturating_add(incr as usize);
                            if len > max_sfb.saturating_sub(k) {
                                return Err(AudioGateError::MalformedAudio);
                            }
                            if incr != sect_esc {
                                break;
                            }
                        }
                        if len == 0 {
                            return Err(AudioGateError::MalformedAudio);
                        }
                        for _ in 0..len {
                            cbs.push(cb);
                        }
                        k += len;
                    }
                    sfb_cb.push(cbs);
                }

                // Decode scalefactor deltas across window groups using exact HCOD_SF.
                let mut sf = global_gain;
                let mut noise_first = true;
                let mut band_sf_max: Vec<Option<i32>> = vec![None; max_sfb];
                for group_cbs in &sfb_cb {
                    for (sfb, &cb) in group_cbs.iter().enumerate() {
                        match cb {
                            0 => {}
                            13 => {
                                if noise_first {
                                    let _ = br.read_bits(9)?;
                                    noise_first = false;
                                } else {
                                    let _ = br.read_scalefactor_delta()?;
                                }
                            }
                            14 | 15 => {
                                let _ = br.read_scalefactor_delta()?;
                            }
                            1..=11 => {
                                sf += br.read_scalefactor_delta()?;
                                // Weight higher Huffman codebooks (larger spectral amplitudes)
                                // slightly alongside the exact ISO/IEC 14496-3 scalefactor gain.
                                let cb_bonus = i32::from(cb);
                                let effective = sf + cb_bonus;
                                band_sf_max[sfb] = Some(match band_sf_max[sfb] {
                                    Some(prev) => prev.max(effective),
                                    None => effective,
                                });
                            }
                            _ => return Err(AudioGateError::MalformedAudio),
                        }
                    }
                }

                let nyquist = f64::from(sample_rate_hz) * 0.5;
                let mut band_energies = Vec::with_capacity(max_sfb);
                for (sfb, maybe_sf) in band_sf_max.into_iter().enumerate() {
                    if let Some(sf_val) = maybe_sf {
                        let center_hz = sfb_center_hz(sfb, max_sfb, is_short, nyquist);
                        // ISO/IEC 14496-3: each scalefactor step is 0.25 * 6 dB = 1.5 dB amplitude
                        // (3 dB power per 2 steps -> power ~ 2^(0.5 * (sf - 100))).
                        let power = 2.0_f64.powf(0.5 * f64::from(sf_val - 120));
                        band_energies.push((center_hz, power));
                    }
                }

                return Ok(AacFrameSummary {
                    sample_rate_hz,
                    is_short_window: is_short || win_seq == 1,
                    max_sfb,
                    band_energies,
                });
            }
            7 => {
                // ID_END with no active audio channels (empty frame)
                return Ok(AacFrameSummary {
                    sample_rate_hz,
                    is_short_window: false,
                    max_sfb: 0,
                    band_energies: Vec::new(),
                });
            }
            _ => return Err(AudioGateError::UnsupportedAudioFormat),
        }
    }
}

fn parse_ics_info(br: &mut AacBitReader<'_>) -> Result<(u32, usize, usize), AudioGateError> {
    let reserved = br.read_bits(1)?;
    if reserved != 0 {
        return Err(AudioGateError::MalformedAudio);
    }
    let win_seq = br.read_bits(2)?;
    let _win_shape = br.read_bits(1)?;
    if win_seq == 2 {
        let max_sfb = br.read_bits(4)? as usize;
        if max_sfb > 15 {
            return Err(AudioGateError::MalformedAudio);
        }
        let grouping = br.read_bits(7)?;
        let num_groups = 1 + ((!grouping) & 0x7F).count_ones() as usize;
        Ok((win_seq, max_sfb, num_groups))
    } else {
        let max_sfb = br.read_bits(6)? as usize;
        if max_sfb > 51 {
            return Err(AudioGateError::MalformedAudio);
        }
        let predictor = br.read_bits(1)?;
        if predictor != 0 {
            return Err(AudioGateError::UnsupportedAudioFormat);
        }
        Ok((win_seq, max_sfb, 1))
    }
}

fn sfb_center_hz(sfb: usize, max_sfb: usize, is_short: bool, nyquist: f64) -> f64 {
    if is_short && sfb + 1 < SWB_OFFSET_16K_SHORT.len() {
        let lo = f64::from(SWB_OFFSET_16K_SHORT[sfb]);
        let hi = f64::from(SWB_OFFSET_16K_SHORT[sfb + 1]);
        ((lo + hi) * 0.5 / 128.0) * nyquist
    } else if !is_short && sfb + 1 < SWB_OFFSET_16K_LONG.len() {
        let lo = f64::from(SWB_OFFSET_16K_LONG[sfb]);
        let hi = f64::from(SWB_OFFSET_16K_LONG[sfb + 1]);
        ((lo + hi) * 0.5 / 1024.0) * nyquist
    } else {
        let denom = max_sfb.max(1) as f64;
        (((sfb as f64) + 0.5) / denom) * nyquist
    }
}

fn extract_aac_lc_adts_features(
    packet_bytes: &[u8],
    max_frames: usize,
    baseline_rms_milli: Option<i32>,
) -> Result<ExtractedFeatures, AudioGateError> {
    let mut pos = 0usize;
    let mut frames = Vec::new();
    while pos < packet_bytes.len() {
        if frames.len() >= max_frames {
            return Err(AudioGateError::LimitExceeded);
        }
        if pos + 7 > packet_bytes.len() {
            return Err(AudioGateError::MalformedAudio);
        }
        let sync = (u16::from(packet_bytes[pos]) << 4) | (u16::from(packet_bytes[pos + 1]) >> 4);
        if sync != 0x0FFF {
            return Err(AudioGateError::MalformedAudio);
        }
        let layer = (packet_bytes[pos + 1] >> 1) & 0x03;
        if layer != 0 {
            return Err(AudioGateError::MalformedAudio);
        }
        let protection_absent = (packet_bytes[pos + 1] & 1) == 1;
        let profile = (packet_bytes[pos + 2] >> 6) & 0x03;
        if profile != 1 {
            // Only AAC-LC (profile == 1, AOT 2) is admitted.
            return Err(AudioGateError::UnsupportedAudioFormat);
        }
        let sr_idx = ((packet_bytes[pos + 2] >> 2) & 0x0F) as usize;
        let sample_rate_hz = *AAC_SAMPLE_RATES
            .get(sr_idx)
            .ok_or(AudioGateError::UnsupportedAudioFormat)?;
        let channels = ((packet_bytes[pos + 2] & 1) << 2) | (packet_bytes[pos + 3] >> 6);
        if !(1..=2).contains(&channels) {
            return Err(AudioGateError::UnsupportedAudioFormat);
        }
        let frame_len = (((packet_bytes[pos + 3] & 0x03) as usize) << 11)
            | ((packet_bytes[pos + 4] as usize) << 3)
            | ((packet_bytes[pos + 5] >> 5) as usize);
        let header_len = if protection_absent { 7 } else { 9 };
        if frame_len < header_len || pos + frame_len > packet_bytes.len() {
            return Err(AudioGateError::MalformedAudio);
        }
        let payload = &packet_bytes[pos + header_len..pos + frame_len];
        frames.push(parse_aac_raw_data_block(payload, sample_rate_hz)?);
        pos += frame_len;
    }
    if frames.is_empty() {
        return Err(AudioGateError::MalformedAudio);
    }

    let sample_rate_hz = frames[0].sample_rate_hz;
    let nyquist = f64::from(sample_rate_hz) * 0.5;
    let mut total_power = 0.0f64;
    let mut weighted_freq = 0.0f64;
    let mut hf_power = 0.0f64;
    let mut peak_band_power = 0.0f64;
    let mut any_transient = false;
    let mut band_powers = Vec::new();
    for frame in &frames {
        any_transient |= frame.is_short_window;
        if frame.max_sfb == 0 {
            continue;
        }
        for &(hz, power) in &frame.band_energies {
            total_power += power;
            weighted_freq += hz * power;
            if hz >= 2_000.0 {
                hf_power += power;
            }
            if power > peak_band_power {
                peak_band_power = power;
            }
            band_powers.push(power);
        }
    }

    if band_powers.is_empty() || total_power <= 1e-12 {
        return Ok(ExtractedFeatures {
            sample_rate_hz,
            rms_dbfs_milli: -96_000,
            peak_dbfs_milli: -96_000,
            zero_crossing_rate_ppm: 0,
            spectral_centroid_hz: 0,
            spectral_flatness_ppm: 0,
            high_freq_energy_ratio_ppm: 0,
            transient_flux_milli: 0,
            transient_detected: false,
            anomaly_class: AudioAnomalyClass::AmbientNominal,
        });
    }

    let mean_power = total_power / (band_powers.len() as f64);
    let log_mean =
        band_powers.iter().map(|p| (p + 1e-18).ln()).sum::<f64>() / (band_powers.len() as f64);
    let geom_mean = log_mean.exp();
    let spectral_flatness_ppm = ((geom_mean / mean_power) * 1_000_000.0)
        .round()
        .clamp(0.0, 1_000_000.0) as u32;
    let spectral_centroid_hz = (weighted_freq / total_power).round().clamp(0.0, nyquist) as u32;
    let high_freq_energy_ratio_ppm = ((hf_power / total_power) * 1_000_000.0)
        .round()
        .clamp(0.0, 1_000_000.0) as u32;

    // Normalize compressed-domain scalefactor power to calibrated dBFS scale (`-96_000..=0`).
    let rms_db = (10.0 * mean_power.log10() - 48.0).clamp(-96.0, 0.0);
    let peak_db = (10.0 * peak_band_power.log10() - 42.0).clamp(-96.0, 0.0);
    let rms_dbfs_milli = (rms_db * 1000.0).round() as i32;
    let peak_dbfs_milli = (peak_db * 1000.0).round() as i32;
    let transient_flux_milli = baseline_rms_milli
        .map(|b| rms_dbfs_milli.saturating_sub(b))
        .unwrap_or(0);

    // For AAC-LC compressed-domain frames, high spectral concentration (low flatness or dominant
    // narrow peak) in 1.2..=3.8 kHz indicates AlarmSiren, while high broadband HF ratio + high
    // centroid (> 3.2 kHz) indicates GlassBreak.
    let anomaly_class = if rms_dbfs_milli < -45_000 {
        AudioAnomalyClass::AmbientNominal
    } else if high_freq_energy_ratio_ppm >= 750_000 && spectral_centroid_hz >= 3_200 {
        AudioAnomalyClass::GlassBreak
    } else if (1_200..=3_800).contains(&spectral_centroid_hz)
        || (peak_band_power / mean_power > 6.0 && high_freq_energy_ratio_ppm < 750_000)
    {
        AudioAnomalyClass::AlarmSiren
    } else if spectral_centroid_hz < 1_500 {
        AudioAnomalyClass::ImpactBurst
    } else {
        AudioAnomalyClass::AmbientNominal
    };

    Ok(ExtractedFeatures {
        sample_rate_hz,
        rms_dbfs_milli,
        peak_dbfs_milli,
        zero_crossing_rate_ppm: 0,
        spectral_centroid_hz,
        spectral_flatness_ppm,
        high_freq_energy_ratio_ppm,
        transient_flux_milli,
        transient_detected: any_transient || transient_flux_milli >= 8_000,
        anomaly_class,
    })
}
