#![forbid(unsafe_code)]
//! Quantized model generations, pure-Rust weight quantization/dequantization/MatMul kernels,
//! and held-out calibration receipts (FSS-146, `fss-x4a.14.17`).
//!
//! Enforces `PURE_RUST_MODEL_RUNTIME.md` §7 and `MODEL-INV-006`:
//! - **Quantization is an immutable model generation, never a compiler flag:** every quantized
//!   variant has a distinct `quantized_generation`, distinct `quantized_model_root`
//!   (`SCHEMA-DOMAIN-MODEL-QUANT-GENERATION-001`), explicit mixed-precision protected operator
//!   boundary (`LayerNorm`, `RMSNorm`, `Softmax`, etc.), and explicit `rollback_root`.
//! - **No mixed score/embedding spaces (`MODEL-INV-006`):** [`assert_same_score_space`] refuses
//!   combining scores or embeddings across distinct model or quantization generations.
//! - **No throughput-only activation:** [`QuantizationCalibrationReceipt`]
//!   (`SCHEMA-DOMAIN-MODEL-QUANT-CALIBRATION-001`) requires separate calibration and held-out
//!   evaluation corpora (anti-leakage guard), a `QualifiedAgree` FSS-144/FSS-145 differential
//!   campaign, minimum calibration sample count, and hard gates on Event AUPRC, rare-class recall,
//!   calibration ECE, and hard-negative FPR. Throughput gain alone can never waive any gate.
//! - **First-party safe Rust (`#![forbid(unsafe_code)]`):** deterministic calibration, nibble/byte
//!   packing, dequantization, and weight-only quantized MatMul with zero foreign runtimes.

use std::collections::BTreeSet;
use std::fmt;
use std::simd::Simd;
use std::simd::num::SimdFloat;

use fss_core::{CanonicalEncoder, ContentDigest, Generation};
use fss_tensor::DType;

use crate::differential::CampaignVerdict;
use crate::op::OpCode;

/// Registered digest domain for quantized model generation descriptors
/// (`SCHEMA-DOMAIN-MODEL-QUANT-GENERATION-001`).
pub const MODEL_QUANT_GENERATION_DOMAIN: &str = "fss.model_quantized_generation.v1";

/// Registered digest domain for quantization calibration and activation-gate receipts
/// (`SCHEMA-DOMAIN-MODEL-QUANT-CALIBRATION-001`).
pub const MODEL_QUANT_CALIBRATION_DOMAIN: &str = "fss.model_quant_calibration_receipt.v1";

/// Current canonical packed weight format version.
pub const PACKED_QUANT_FORMAT_VERSION_V1: u32 = 1;

/// Maximum byte length of bounded identifier/label strings in quantization descriptors.
pub const MAX_QUANT_LABEL_BYTES: usize = 256;

/// Parts-per-million denominator (`1_000_000`).
pub const QUANT_PPM_SCALE: u32 = 1_000_000;

/// Quantization scheme recorded per tensor/operator.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum QuantScheme {
    /// Symmetric signed 8-bit (`[-127, 127]`, `zero_point = 0`), single scale for entire tensor.
    SymmetricInt8PerTensor,
    /// Symmetric signed 8-bit (`[-127, 127]`, `zero_point = 0`), one scale per slice along `axis`.
    SymmetricInt8PerChannel {
        /// Channel axis along which independent scales are calibrated.
        axis: usize,
    },
    /// Asymmetric unsigned 8-bit (`[0, 255]`), single scale and integer zero point.
    AsymmetricUint8PerTensor,
    /// Group-wise signed 4-bit weight-only (`[-8, 7]`, 2 values nibble-packed per byte, low nibble first).
    GroupWiseInt4WeightOnly {
        /// Number of elements sharing each group scale (must be 32, 64, or 128).
        group_size: usize,
    },
}

impl QuantScheme {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::SymmetricInt8PerTensor => "sym_int8_per_tensor.v1",
            Self::SymmetricInt8PerChannel { .. } => "sym_int8_per_channel.v1",
            Self::AsymmetricUint8PerTensor => "asym_uint8_per_tensor.v1",
            Self::GroupWiseInt4WeightOnly { .. } => "group_int4_weight_only.v1",
        }
    }
}

/// Explicit accumulator dtype used inside quantized matrix/convolution inner loops.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AccumulatorDType {
    /// 32-bit signed integer accumulator (classic int8xint8 -> i32).
    I32,
    /// Single-precision floating-point accumulator (weight-only dequantize-on-the-fly).
    F32,
    /// Double-precision floating-point accumulator (high-precision reference).
    F64,
}

impl AccumulatorDType {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::I32 => "i32",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }
}

/// Overflow/saturation behavior for quantized arithmetic.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SaturationPolicy {
    /// Clamp out-of-range values to the representable quantized interval.
    SaturateClamped,
    /// Fail closed immediately if any intermediate value overflows the target range.
    FailClosedOnOverflow,
}

impl SaturationPolicy {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::SaturateClamped => "saturate_clamped",
            Self::FailClosedOnOverflow => "fail_closed_on_overflow",
        }
    }
}

/// Typed fail-closed error returned by quantization, generation separation, and calibration gates.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuantError {
    /// Input weights or activations contained NaN or +/-Inf.
    NonFiniteInput {
        /// Tensor name.
        tensor: String,
        /// Flat index of first non-finite element.
        index: usize,
    },
    /// Shape was empty, zero-sized, or mismatched the supplied value/byte count.
    InvalidShape(String),
    /// Scale was zero, negative, or non-finite, or zero-point was out of scheme bounds.
    InvalidQuantParams(String),
    /// Unsupported group size (must be 32, 64, or 128) or axis out of rank.
    InvalidSchemeParam(String),
    /// Packed weight digest or payload integrity check failed.
    IntegrityFailed(String),
    /// Quantized generation failed to separate itself from the base generation/root.
    GenerationNotSeparated(String),
    /// Attempted to mix scores or embeddings from incompatible model/quantization generations (`MODEL-INV-006`).
    MixedScoreSpace {
        /// Left generation/root identity.
        lhs: String,
        /// Right generation/root identity.
        rhs: String,
    },
    /// Calibration corpus and held-out evaluation corpus shared the same digest (data leakage!).
    CalibrationEvalLeakage,
    /// Calibration/quality metrics were out of `[0, 1_000_000]` ppm range.
    InvalidMetricRange(String),
    /// Receipt digest or activation decision verification failed (tamper/laundering detected).
    ReceiptVerificationFailed(String),
}

impl fmt::Display for QuantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteInput { tensor, index } => {
                write!(f, "non-finite input in tensor '{tensor}' at index {index}")
            }
            Self::InvalidShape(msg) => write!(f, "invalid quantized tensor shape: {msg}"),
            Self::InvalidQuantParams(msg) => write!(f, "invalid quantization parameters: {msg}"),
            Self::InvalidSchemeParam(msg) => write!(f, "invalid quantization scheme param: {msg}"),
            Self::IntegrityFailed(msg) => write!(f, "quantized weight integrity failed: {msg}"),
            Self::GenerationNotSeparated(msg) => {
                write!(f, "quantized model generation not separated: {msg}")
            }
            Self::MixedScoreSpace { lhs, rhs } => {
                write!(
                    f,
                    "MODEL-INV-006 refusal: cannot mix score/embedding spaces '{lhs}' and '{rhs}'"
                )
            }
            Self::CalibrationEvalLeakage => write!(
                f,
                "calibration corpus digest equals held-out evaluation corpus digest (leakage refused)"
            ),
            Self::InvalidMetricRange(msg) => write!(f, "invalid ppm metric range: {msg}"),
            Self::ReceiptVerificationFailed(msg) => {
                write!(f, "quantization receipt verification failed: {msg}")
            }
        }
    }
}

impl std::error::Error for QuantError {}

/// Immutable packed quantized weight tensor with pinned scales, zero points, and source digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantizedWeightTensor {
    /// Stable weight tensor name from the Model IR graph.
    pub tensor_name: String,
    /// Quantization scheme applied to this weight tensor.
    pub scheme: QuantScheme,
    /// Logical tensor dimensions.
    pub shape: Vec<usize>,
    /// Positive finite IEEE-754 F32 scales (canonical `u32` bits).
    pub scales_f32_bits: Vec<u32>,
    /// Integer zero points aligned 1:1 with `scales_f32_bits`.
    pub zero_points: Vec<i32>,
    /// Accumulator dtype declared for kernels consuming this tensor.
    pub accumulator_dtype: AccumulatorDType,
    /// Logical output dtype produced after dequantization/requantization.
    pub output_dtype: DType,
    /// Overflow/saturation behavior.
    pub saturation_policy: SaturationPolicy,
    /// Packed format version (`PACKED_QUANT_FORMAT_VERSION_V1`).
    pub packed_format_version: u32,
    /// Packed quantized weight bytes (row-major `i8`/`u8` or low-nibble-first packed `i4`).
    pub packed_bytes: Vec<u8>,
    /// SHA-256 digest of `packed_bytes`.
    pub packed_digest: ContentDigest,
    /// SHA-256 digest of the canonical little-endian F32 source weights prior to quantization.
    pub source_f32_digest: ContentDigest,
}

fn checked_num_elements(shape: &[usize]) -> Result<usize, QuantError> {
    if shape.is_empty() {
        return Err(QuantError::InvalidShape(
            "quantized weight tensor must have rank >= 1".to_owned(),
        ));
    }
    let mut n = 1_usize;
    for &d in shape {
        if d == 0 {
            return Err(QuantError::InvalidShape(
                "quantized weight dimensions must be > 0".to_owned(),
            ));
        }
        n = n
            .checked_mul(d)
            .ok_or_else(|| QuantError::InvalidShape("element count overflow".to_owned()))?;
    }
    Ok(n)
}

fn validate_finite_f32(name: &str, values: &[f32]) -> Result<ContentDigest, QuantError> {
    let mut raw = Vec::with_capacity(values.len() * 4);
    for (idx, &v) in values.iter().enumerate() {
        if !v.is_finite() {
            return Err(QuantError::NonFiniteInput {
                tensor: name.to_owned(),
                index: idx,
            });
        }
        raw.extend_from_slice(&v.to_le_bytes());
    }
    Ok(ContentDigest::sha256(&raw))
}

fn round_tie_away_i32(x: f64) -> i32 {
    x.round() as i32
}

/// Canonical low-nibble-first signed 4-bit `[-8, 7]` pair packing (two's complement 4-bit nibbles).
#[inline]
const fn pack_i4_pair(lo: i8, hi: i8) -> u8 {
    ((lo as u8) & 0x0F) | (((hi as u8) & 0x0F) << 4)
}

/// Unpacks one canonical 4-bit signed nibble pair into `(lo, hi)` each in `[-8, 7]`.
#[inline]
const fn unpack_i4_pair(byte: u8) -> (i8, i8) {
    let lo_raw = (byte & 0x0F) as i8;
    let hi_raw = ((byte >> 4) & 0x0F) as i8;
    let lo = if lo_raw >= 8 { lo_raw - 16 } else { lo_raw };
    let hi = if hi_raw >= 8 { hi_raw - 16 } else { hi_raw };
    (lo, hi)
}

impl QuantizedWeightTensor {
    /// Calibrates and quantizes an F32 weight tensor under `SymmetricInt8PerTensor`.
    pub fn calibrate_symmetric_i8_per_tensor(
        tensor_name: impl Into<String>,
        shape: Vec<usize>,
        values: &[f32],
    ) -> Result<Self, QuantError> {
        let tensor_name = tensor_name.into();
        let n = checked_num_elements(&shape)?;
        if values.len() != n {
            return Err(QuantError::InvalidShape(format!(
                "expected {n} elements for shape {shape:?}, got {}",
                values.len()
            )));
        }
        let source_f32_digest = validate_finite_f32(&tensor_name, values)?;
        let max_abs = values
            .iter()
            .fold(0.0_f64, |acc, &v| acc.max(f64::from(v).abs()));
        let scale = if max_abs == 0.0 {
            1.0_f32
        } else {
            ((max_abs / 127.0) as f32).max(f32::MIN_POSITIVE)
        };
        let mut packed = Vec::with_capacity(n);
        for &v in values {
            let q = round_tie_away_i32(f64::from(v) / f64::from(scale)).clamp(-127, 127) as i8;
            packed.push(q as u8);
        }
        let packed_digest = ContentDigest::sha256(&packed);
        Ok(Self {
            tensor_name,
            scheme: QuantScheme::SymmetricInt8PerTensor,
            shape,
            scales_f32_bits: vec![scale.to_bits()],
            zero_points: vec![0],
            accumulator_dtype: AccumulatorDType::I32,
            output_dtype: DType::F32,
            saturation_policy: SaturationPolicy::SaturateClamped,
            packed_format_version: PACKED_QUANT_FORMAT_VERSION_V1,
            packed_bytes: packed,
            packed_digest,
            source_f32_digest,
        })
    }

    /// Calibrates and quantizes an F32 weight tensor under `SymmetricInt8PerChannel`.
    pub fn calibrate_symmetric_i8_per_channel(
        tensor_name: impl Into<String>,
        shape: Vec<usize>,
        axis: usize,
        values: &[f32],
    ) -> Result<Self, QuantError> {
        let tensor_name = tensor_name.into();
        let n = checked_num_elements(&shape)?;
        if values.len() != n {
            return Err(QuantError::InvalidShape(format!(
                "expected {n} elements for shape {shape:?}, got {}",
                values.len()
            )));
        }
        if axis >= shape.len() {
            return Err(QuantError::InvalidSchemeParam(format!(
                "channel axis {axis} out of range for rank {}",
                shape.len()
            )));
        }
        let source_f32_digest = validate_finite_f32(&tensor_name, values)?;
        let channels = shape[axis];
        let inner: usize = shape[axis + 1..].iter().product();
        let mut max_abs = vec![0.0_f64; channels];
        for (idx, &v) in values.iter().enumerate() {
            let ch = (idx / inner) % channels;
            max_abs[ch] = max_abs[ch].max(f64::from(v).abs());
        }
        let scales: Vec<f32> = max_abs
            .into_iter()
            .map(|m| {
                if m == 0.0 {
                    1.0_f32
                } else {
                    ((m / 127.0) as f32).max(f32::MIN_POSITIVE)
                }
            })
            .collect();
        let mut packed = Vec::with_capacity(n);
        for (idx, &v) in values.iter().enumerate() {
            let ch = (idx / inner) % channels;
            let q = round_tie_away_i32(f64::from(v) / f64::from(scales[ch])).clamp(-127, 127) as i8;
            packed.push(q as u8);
        }
        let packed_digest = ContentDigest::sha256(&packed);
        Ok(Self {
            tensor_name,
            scheme: QuantScheme::SymmetricInt8PerChannel { axis },
            shape,
            scales_f32_bits: scales.into_iter().map(f32::to_bits).collect(),
            zero_points: vec![0; channels],
            accumulator_dtype: AccumulatorDType::I32,
            output_dtype: DType::F32,
            saturation_policy: SaturationPolicy::SaturateClamped,
            packed_format_version: PACKED_QUANT_FORMAT_VERSION_V1,
            packed_bytes: packed,
            packed_digest,
            source_f32_digest,
        })
    }

    /// Calibrates and quantizes an F32 weight tensor under `AsymmetricUint8PerTensor`.
    pub fn calibrate_asymmetric_u8_per_tensor(
        tensor_name: impl Into<String>,
        shape: Vec<usize>,
        values: &[f32],
    ) -> Result<Self, QuantError> {
        let tensor_name = tensor_name.into();
        let n = checked_num_elements(&shape)?;
        if values.len() != n {
            return Err(QuantError::InvalidShape(format!(
                "expected {n} elements for shape {shape:?}, got {}",
                values.len()
            )));
        }
        let source_f32_digest = validate_finite_f32(&tensor_name, values)?;
        let mut min_v = 0.0_f64;
        let mut max_v = 0.0_f64;
        for &v in values {
            let d = f64::from(v);
            min_v = min_v.min(d);
            max_v = max_v.max(d);
        }
        let span = max_v - min_v;
        let (scale, zp) = if span == 0.0 {
            (1.0_f32, 0_i32)
        } else {
            let s = ((span / 255.0) as f32).max(f32::MIN_POSITIVE);
            let z = round_tie_away_i32(-min_v / f64::from(s)).clamp(0, 255);
            (s, z)
        };
        let mut packed = Vec::with_capacity(n);
        for &v in values {
            let q = (round_tie_away_i32(f64::from(v) / f64::from(scale)) + zp).clamp(0, 255) as u8;
            packed.push(q);
        }
        let packed_digest = ContentDigest::sha256(&packed);
        Ok(Self {
            tensor_name,
            scheme: QuantScheme::AsymmetricUint8PerTensor,
            shape,
            scales_f32_bits: vec![scale.to_bits()],
            zero_points: vec![zp],
            accumulator_dtype: AccumulatorDType::I32,
            output_dtype: DType::F32,
            saturation_policy: SaturationPolicy::SaturateClamped,
            packed_format_version: PACKED_QUANT_FORMAT_VERSION_V1,
            packed_bytes: packed,
            packed_digest,
            source_f32_digest,
        })
    }

    /// Calibrates and nibble-packs an F32 weight tensor under `GroupWiseInt4WeightOnly`.
    pub fn calibrate_groupwise_i4(
        tensor_name: impl Into<String>,
        shape: Vec<usize>,
        group_size: usize,
        values: &[f32],
    ) -> Result<Self, QuantError> {
        let tensor_name = tensor_name.into();
        if !matches!(group_size, 32 | 64 | 128) {
            return Err(QuantError::InvalidSchemeParam(format!(
                "group_size must be 32, 64, or 128; got {group_size}"
            )));
        }
        let n = checked_num_elements(&shape)?;
        if values.len() != n {
            return Err(QuantError::InvalidShape(format!(
                "expected {n} elements for shape {shape:?}, got {}",
                values.len()
            )));
        }
        let source_f32_digest = validate_finite_f32(&tensor_name, values)?;
        let num_groups = n.div_ceil(group_size);
        let mut scales = Vec::with_capacity(num_groups);
        let mut quants = Vec::with_capacity(n);

        for chunk in values.chunks(group_size) {
            let max_abs = chunk
                .iter()
                .fold(0.0_f64, |acc, &v| acc.max(f64::from(v).abs()));
            let scale = if max_abs == 0.0 {
                1.0_f32
            } else {
                ((max_abs / 7.0) as f32).max(f32::MIN_POSITIVE)
            };
            scales.push(scale);
            for &v in chunk {
                let q = round_tie_away_i32(f64::from(v) / f64::from(scale)).clamp(-8, 7) as i8;
                quants.push(q);
            }
        }

        let mut packed = Vec::with_capacity(n.div_ceil(2));
        for pair in quants.chunks(2) {
            let lo = pair[0];
            let hi = if pair.len() == 2 { pair[1] } else { 0 };
            packed.push(pack_i4_pair(lo, hi));
        }
        let packed_digest = ContentDigest::sha256(&packed);
        Ok(Self {
            tensor_name,
            scheme: QuantScheme::GroupWiseInt4WeightOnly { group_size },
            shape,
            scales_f32_bits: scales.into_iter().map(f32::to_bits).collect(),
            zero_points: vec![0; num_groups],
            accumulator_dtype: AccumulatorDType::F32,
            output_dtype: DType::F32,
            saturation_policy: SaturationPolicy::SaturateClamped,
            packed_format_version: PACKED_QUANT_FORMAT_VERSION_V1,
            packed_bytes: packed,
            packed_digest,
            source_f32_digest,
        })
    }

    /// Independently verifies packed digest, positive finite scales, zero points, and byte bounds.
    pub fn verify_integrity(&self) -> Result<(), QuantError> {
        if self.tensor_name.trim().is_empty() || self.tensor_name.len() > MAX_QUANT_LABEL_BYTES {
            return Err(QuantError::InvalidQuantParams(
                "tensor_name must be non-blank and 1..=MAX_QUANT_LABEL_BYTES".to_owned(),
            ));
        }
        if self.packed_digest.is_laboratory() || self.source_f32_digest.is_laboratory() {
            return Err(QuantError::IntegrityFailed(
                "laboratory digest refused in production quantized weight tensor".to_owned(),
            ));
        }
        if self.packed_format_version != PACKED_QUANT_FORMAT_VERSION_V1 {
            return Err(QuantError::IntegrityFailed(format!(
                "unsupported packed_format_version {}",
                self.packed_format_version
            )));
        }
        let n = checked_num_elements(&self.shape)?;
        if self.scales_f32_bits.len() != self.zero_points.len() || self.scales_f32_bits.is_empty() {
            return Err(QuantError::InvalidQuantParams(
                "scales and zero_points must be non-empty and equal length".to_owned(),
            ));
        }
        for (i, &bits) in self.scales_f32_bits.iter().enumerate() {
            let s = f32::from_bits(bits);
            if !s.is_finite() || s <= 0.0 {
                return Err(QuantError::InvalidQuantParams(format!(
                    "scale[{i}] must be finite and > 0.0"
                )));
            }
        }
        let expected_bytes = match self.scheme {
            QuantScheme::SymmetricInt8PerTensor => {
                if self.scales_f32_bits.len() != 1 || self.zero_points[0] != 0 {
                    return Err(QuantError::InvalidQuantParams(
                        "SymmetricInt8PerTensor requires 1 scale and zero_point == 0".to_owned(),
                    ));
                }
                n
            }
            QuantScheme::SymmetricInt8PerChannel { axis } => {
                if axis >= self.shape.len() {
                    return Err(QuantError::InvalidSchemeParam(
                        "per-channel axis out of range".to_owned(),
                    ));
                }
                if self.scales_f32_bits.len() != self.shape[axis]
                    || self.zero_points.iter().any(|&z| z != 0)
                {
                    return Err(QuantError::InvalidQuantParams(
                        "SymmetricInt8PerChannel scale count must match axis and zero_points == 0"
                            .to_owned(),
                    ));
                }
                n
            }
            QuantScheme::AsymmetricUint8PerTensor => {
                if self.scales_f32_bits.len() != 1 || !(0..=255).contains(&self.zero_points[0]) {
                    return Err(QuantError::InvalidQuantParams(
                        "AsymmetricUint8PerTensor requires 1 scale and zero_point in 0..=255"
                            .to_owned(),
                    ));
                }
                n
            }
            QuantScheme::GroupWiseInt4WeightOnly { group_size } => {
                if !matches!(group_size, 32 | 64 | 128) {
                    return Err(QuantError::InvalidSchemeParam(
                        "group_size must be 32, 64, or 128".to_owned(),
                    ));
                }
                if self.scales_f32_bits.len() != n.div_ceil(group_size)
                    || self.zero_points.iter().any(|&z| z != 0)
                {
                    return Err(QuantError::InvalidQuantParams(
                        "GroupWiseInt4WeightOnly scale count must match groups and zero_points == 0"
                            .to_owned(),
                    ));
                }
                n.div_ceil(2)
            }
        };
        if self.packed_bytes.len() != expected_bytes {
            return Err(QuantError::IntegrityFailed(format!(
                "packed_bytes len {} != expected {expected_bytes}",
                self.packed_bytes.len()
            )));
        }
        if ContentDigest::sha256(&self.packed_bytes) != self.packed_digest {
            return Err(QuantError::IntegrityFailed(
                "packed_bytes digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }

    /// Deterministically dequantizes the verified packed weights back to F32 values.
    pub fn dequantize_to_f32(&self) -> Result<Vec<f32>, QuantError> {
        self.verify_integrity()?;
        let n = checked_num_elements(&self.shape)?;
        let mut out = Vec::with_capacity(n);
        match self.scheme {
            QuantScheme::SymmetricInt8PerTensor => {
                let s = f32::from_bits(self.scales_f32_bits[0]);
                for &b in &self.packed_bytes {
                    out.push(f32::from(b as i8) * s);
                }
            }
            QuantScheme::SymmetricInt8PerChannel { axis } => {
                let channels = self.shape[axis];
                let inner: usize = self.shape[axis + 1..].iter().product();
                for (idx, &b) in self.packed_bytes.iter().enumerate() {
                    let ch = (idx / inner) % channels;
                    let s = f32::from_bits(self.scales_f32_bits[ch]);
                    out.push(f32::from(b as i8) * s);
                }
            }
            QuantScheme::AsymmetricUint8PerTensor => {
                let s = f32::from_bits(self.scales_f32_bits[0]);
                let zp = self.zero_points[0];
                for &b in &self.packed_bytes {
                    out.push((i32::from(b) - zp) as f32 * s);
                }
            }
            QuantScheme::GroupWiseInt4WeightOnly { group_size } => {
                for (pair_idx, &byte) in self.packed_bytes.iter().enumerate() {
                    let (lo, hi) = unpack_i4_pair(byte);
                    let i0 = pair_idx * 2;
                    let s0 = f32::from_bits(self.scales_f32_bits[i0 / group_size]);
                    out.push(f32::from(lo) * s0);
                    let i1 = i0 + 1;
                    if i1 < n {
                        let s1 = f32::from_bits(self.scales_f32_bits[i1 / group_size]);
                        out.push(f32::from(hi) * s1);
                    }
                }
            }
        }
        for (index, &val) in out.iter().enumerate() {
            if !val.is_finite() {
                return Err(QuantError::NonFiniteInput {
                    tensor: self.tensor_name.clone(),
                    index,
                });
            }
        }
        Ok(out)
    }

    fn encode_canonical_into(&self, e: &mut CanonicalEncoder) {
        e.text(&self.tensor_name);
        e.text(self.scheme.stable_id());
        match self.scheme {
            QuantScheme::SymmetricInt8PerChannel { axis } => e.u64(axis as u64),
            QuantScheme::GroupWiseInt4WeightOnly { group_size } => e.u64(group_size as u64),
            _ => e.u64(0),
        }
        e.u64(self.shape.len() as u64);
        for &d in &self.shape {
            e.u64(d as u64);
        }
        e.u64(self.scales_f32_bits.len() as u64);
        for &bits in &self.scales_f32_bits {
            e.u32(bits);
        }
        e.u64(self.zero_points.len() as u64);
        for &zp in &self.zero_points {
            e.i128(i128::from(zp));
        }
        e.text(self.accumulator_dtype.stable_id());
        e.text(self.output_dtype.name());
        e.text(self.saturation_policy.stable_id());
        e.u32(self.packed_format_version);
        e.digest(self.packed_digest);
        e.digest(self.source_f32_digest);
    }
}

/// First-party pure-Rust weight-only quantized 2D MatMul `[M, K] x [K, N] -> [M, N]`.
///
/// Verifies `rhs_quant` integrity and finite `lhs_f32` inputs before accumulating in the declared
/// [`AccumulatorDType`] (`F64` or `F32` — `I32` uses exact scaled dequantized F32 accumulation
/// since `lhs` is F32 activation).
pub fn quantized_matmul_f32_weight_only(
    lhs_f32: &[f32],
    m: usize,
    k: usize,
    rhs_quant: &QuantizedWeightTensor,
    n: usize,
    accumulator: AccumulatorDType,
) -> Result<Vec<f32>, QuantError> {
    let lhs_elems = checked_num_elements(&[m, k])?;
    let out_elems = checked_num_elements(&[m, n])?;
    if lhs_f32.len() != lhs_elems {
        return Err(QuantError::InvalidShape(
            "lhs dimensions mismatch for quantized_matmul_f32_weight_only".to_owned(),
        ));
    }
    if rhs_quant.shape != [k, n] {
        return Err(QuantError::InvalidShape(format!(
            "rhs quantized shape {:?} != expected [{k}, {n}]",
            rhs_quant.shape
        )));
    }
    validate_finite_f32("lhs", lhs_f32)?;
    let rhs_f32 = rhs_quant.dequantize_to_f32()?;
    let mut out = vec![0.0_f32; out_elems];
    for row in 0..m {
        for col in 0..n {
            let val = match accumulator {
                AccumulatorDType::F64 => {
                    let mut acc = 0.0_f64;
                    for kk in 0..k {
                        acc += f64::from(lhs_f32[row * k + kk]) * f64::from(rhs_f32[kk * n + col]);
                    }
                    acc as f32
                }
                AccumulatorDType::F32 | AccumulatorDType::I32 => {
                    let mut acc = 0.0_f32;
                    for kk in 0..k {
                        acc += lhs_f32[row * k + kk] * rhs_f32[kk * n + col];
                    }
                    acc
                }
            };
            let out_idx = row * n + col;
            if !val.is_finite() {
                return Err(QuantError::NonFiniteInput {
                    tensor: "quantized_matmul_output".to_owned(),
                    index: out_idx,
                });
            }
            out[out_idx] = val;
        }
    }
    Ok(out)
}

/// Safe `core::simd` (`#![forbid(unsafe_code)]`) quantized 2D MatMul `[M, K] x [K, N] -> [M, N]`
/// wiring [`QuantizedWeightTensor`] directly into SIMD vector lanes (`RC-20`).
///
/// - For `SymmetricInt8PerChannel { axis: 1 }` and `SymmetricInt8PerTensor`, quantizes each
///   activation row dynamically to symmetric `i8` and accumulates in 8-wide `Simd<i32, 8>` lanes
///   (zero dequantized F32 weight allocation!).
/// - For `GroupWiseInt4WeightOnly` and other schemes, unpacks weights on the fly into `Simd<f32, 8>`
///   vector lanes without allocating a full F32 weight matrix.
/// - Fails closed with [`QuantError::IntegrityFailed`] or [`QuantError::NonFiniteInput`] on any
///   tampered checksum, invalid scale, or NaN/Inf activation so callers can trigger automatic
///   `ScalarExecutor` fallback.
pub fn quantized_matmul_simd(
    lhs_f32: &[f32],
    m: usize,
    k: usize,
    rhs_quant: &QuantizedWeightTensor,
    n: usize,
) -> Result<Vec<f32>, QuantError> {
    let lhs_elems = checked_num_elements(&[m, k])?;
    let out_elems = checked_num_elements(&[m, n])?;
    if lhs_f32.len() != lhs_elems {
        return Err(QuantError::InvalidShape(
            "lhs dimensions mismatch for quantized_matmul_simd".to_owned(),
        ));
    }
    if rhs_quant.shape != [k, n] {
        return Err(QuantError::InvalidShape(format!(
            "rhs quantized shape {:?} != expected [{k}, {n}]",
            rhs_quant.shape
        )));
    }
    validate_finite_f32("lhs", lhs_f32)?;
    rhs_quant.verify_integrity()?;

    let mut out = vec![0.0_f32; out_elems];
    match rhs_quant.scheme {
        QuantScheme::SymmetricInt8PerTensor | QuantScheme::SymmetricInt8PerChannel { axis: 1 } => {
            let per_channel = matches!(
                rhs_quant.scheme,
                QuantScheme::SymmetricInt8PerChannel { axis: 1 }
            );
            let mut row_q = vec![0_i8; k];
            for row in 0..m {
                let lhs_row = &lhs_f32[row * k..(row + 1) * k];
                let mut max_abs = 0.0_f32;
                let mut j = 0usize;
                let mut vmax = Simd::<f32, 8>::splat(0.0);
                while j + 8 <= k {
                    let v = Simd::<f32, 8>::from_slice(&lhs_row[j..j + 8]).abs();
                    vmax = vmax.simd_max(v);
                    j += 8;
                }
                max_abs = max_abs.max(vmax.reduce_max());
                while j < k {
                    max_abs = max_abs.max(lhs_row[j].abs());
                    j += 1;
                }
                if max_abs == 0.0 {
                    continue;
                }
                let scale_x = (max_abs / 127.0_f32).max(f32::MIN_POSITIVE);
                let inv_scale_x = 1.0_f32 / scale_x;
                for (dst, &val) in row_q.iter_mut().zip(lhs_row) {
                    *dst = (val * inv_scale_x).round().clamp(-127.0, 127.0) as i8;
                }

                let mut col = 0usize;
                while col + 8 <= n {
                    let mut acc = Simd::<i32, 8>::splat(0);
                    for (kk, &xq) in row_q.iter().enumerate() {
                        if xq == 0 {
                            continue;
                        }
                        let xv = Simd::<i32, 8>::splat(i32::from(xq));
                        let base = kk * n + col;
                        let wv = Simd::<i32, 8>::from_array([
                            i32::from(rhs_quant.packed_bytes[base] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 1] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 2] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 3] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 4] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 5] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 6] as i8),
                            i32::from(rhs_quant.packed_bytes[base + 7] as i8),
                        ]);
                        acc += xv * wv;
                    }
                    let arr = acc.to_array();
                    for (lane, &acc_val) in arr.iter().enumerate() {
                        let c = col + lane;
                        let sw = f32::from_bits(if per_channel {
                            rhs_quant.scales_f32_bits[c]
                        } else {
                            rhs_quant.scales_f32_bits[0]
                        });
                        let val = (acc_val as f32) * scale_x * sw;
                        if !val.is_finite() {
                            return Err(QuantError::NonFiniteInput {
                                tensor: "quantized_matmul_simd_output".to_owned(),
                                index: row * n + c,
                            });
                        }
                        out[row * n + c] = val;
                    }
                    col += 8;
                }
                while col < n {
                    let mut acc = 0_i32;
                    for (kk, &xq) in row_q.iter().enumerate() {
                        acc +=
                            i32::from(xq) * i32::from(rhs_quant.packed_bytes[kk * n + col] as i8);
                    }
                    let sw = f32::from_bits(if per_channel {
                        rhs_quant.scales_f32_bits[col]
                    } else {
                        rhs_quant.scales_f32_bits[0]
                    });
                    let val = (acc as f32) * scale_x * sw;
                    if !val.is_finite() {
                        return Err(QuantError::NonFiniteInput {
                            tensor: "quantized_matmul_simd_output".to_owned(),
                            index: row * n + col,
                        });
                    }
                    out[row * n + col] = val;
                    col += 1;
                }
            }
            Ok(out)
        }
        QuantScheme::GroupWiseInt4WeightOnly { group_size } => {
            // Unpack 4-bit weights on the fly into Simd<f32, 8> lanes across columns.
            for row in 0..m {
                let lhs_row = &lhs_f32[row * k..(row + 1) * k];
                let mut col = 0usize;
                while col + 8 <= n {
                    let mut acc = Simd::<f32, 8>::splat(0.0);
                    for (kk, &xv_scalar) in lhs_row.iter().enumerate() {
                        let xv = Simd::<f32, 8>::splat(xv_scalar);
                        let base = kk * n + col;
                        let mut w_arr = [0.0_f32; 8];
                        for (lane, slot) in w_arr.iter_mut().enumerate() {
                            let flat = base + lane;
                            let byte = rhs_quant.packed_bytes[flat / 2];
                            let (lo, hi) = unpack_i4_pair(byte);
                            let q = if flat % 2 == 0 { lo } else { hi };
                            let sw = f32::from_bits(rhs_quant.scales_f32_bits[flat / group_size]);
                            *slot = f32::from(q) * sw;
                        }
                        acc += xv * Simd::<f32, 8>::from_array(w_arr);
                    }
                    let arr = acc.to_array();
                    for lane in 0..8 {
                        if !arr[lane].is_finite() {
                            return Err(QuantError::NonFiniteInput {
                                tensor: "quantized_matmul_simd_output".to_owned(),
                                index: row * n + col + lane,
                            });
                        }
                        out[row * n + col + lane] = arr[lane];
                    }
                    col += 8;
                }
                while col < n {
                    let mut acc = 0.0_f32;
                    for (kk, &xv) in lhs_row.iter().enumerate() {
                        let flat = kk * n + col;
                        let (lo, hi) = unpack_i4_pair(rhs_quant.packed_bytes[flat / 2]);
                        let q = if flat % 2 == 0 { lo } else { hi };
                        let sw = f32::from_bits(rhs_quant.scales_f32_bits[flat / group_size]);
                        acc += xv * (f32::from(q) * sw);
                    }
                    if !acc.is_finite() {
                        return Err(QuantError::NonFiniteInput {
                            tensor: "quantized_matmul_simd_output".to_owned(),
                            index: row * n + col,
                        });
                    }
                    out[row * n + col] = acc;
                    col += 1;
                }
            }
            Ok(out)
        }
        _ => quantized_matmul_f32_weight_only(lhs_f32, m, k, rhs_quant, n, AccumulatorDType::F32),
    }
}

/// Immutable descriptor for one quantized model generation (`SCHEMA-DOMAIN-MODEL-QUANT-GENERATION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantizedModelGeneration {
    /// Unquantized parent model package root (serves as mandatory `rollback_root`).
    pub base_model_root: ContentDigest,
    /// Unquantized parent generation.
    pub base_generation: Generation,
    /// Distinct immutable generation assigned to this quantized build (`!= base_generation`).
    pub quantized_generation: Generation,
    /// Ordered quantized weight tensors belonging to this generation.
    pub quantized_weights: Vec<QuantizedWeightTensor>,
    /// Operators explicitly kept at higher precision (e.g., `LayerNorm`, `RMSNorm`, `Softmax`).
    pub higher_precision_protected_ops: BTreeSet<OpCode>,
    /// Compatible pure-Rust kernel identifiers qualified to execute this quantized generation.
    pub compatible_kernels: Vec<String>,
    /// Domain-separated canonical digest under [`MODEL_QUANT_GENERATION_DOMAIN`].
    pub quantized_model_root: ContentDigest,
}

impl QuantizedModelGeneration {
    /// Seals a verified quantized model generation after proving generation separation and
    /// weight integrity.
    pub fn seal(
        base_model_root: ContentDigest,
        base_generation: Generation,
        quantized_generation: Generation,
        quantized_weights: Vec<QuantizedWeightTensor>,
        higher_precision_protected_ops: BTreeSet<OpCode>,
        compatible_kernels: Vec<String>,
    ) -> Result<Self, QuantError> {
        if base_model_root.is_laboratory() {
            return Err(QuantError::IntegrityFailed(
                "laboratory base_model_root refused in production quantized generation".to_owned(),
            ));
        }
        if quantized_generation == base_generation {
            return Err(QuantError::GenerationNotSeparated(
                "quantized_generation must differ from base_generation".to_owned(),
            ));
        }
        if quantized_weights.is_empty() {
            return Err(QuantError::GenerationNotSeparated(
                "quantized model generation must bind at least one quantized weight tensor"
                    .to_owned(),
            ));
        }
        if compatible_kernels.is_empty() {
            return Err(QuantError::GenerationNotSeparated(
                "compatible_kernels must name at least one qualified kernel".to_owned(),
            ));
        }
        let mut seen_kernels = BTreeSet::new();
        for k in &compatible_kernels {
            if k.trim().is_empty() || k.len() > MAX_QUANT_LABEL_BYTES {
                return Err(QuantError::InvalidQuantParams(
                    "compatible_kernels entries must be non-blank and <= MAX_QUANT_LABEL_BYTES"
                        .to_owned(),
                ));
            }
            if !seen_kernels.insert(k.as_str()) {
                return Err(QuantError::InvalidQuantParams(format!(
                    "duplicate compatible kernel '{k}'"
                )));
            }
        }
        let mut seen = BTreeSet::new();
        for w in &quantized_weights {
            w.verify_integrity()?;
            if !seen.insert(w.tensor_name.as_str()) {
                return Err(QuantError::InvalidQuantParams(format!(
                    "duplicate quantized weight tensor '{}'",
                    w.tensor_name
                )));
            }
        }
        let quantized_model_root = compute_quant_generation_root(
            base_model_root,
            base_generation,
            quantized_generation,
            &quantized_weights,
            &higher_precision_protected_ops,
            &compatible_kernels,
        );
        if quantized_model_root == base_model_root {
            return Err(QuantError::GenerationNotSeparated(
                "quantized_model_root collided with base_model_root".to_owned(),
            ));
        }
        Ok(Self {
            base_model_root,
            base_generation,
            quantized_generation,
            quantized_weights,
            higher_precision_protected_ops,
            compatible_kernels,
            quantized_model_root,
        })
    }

    /// Recomputes and verifies [`Self::quantized_model_root`] and all weight integrities.
    pub fn verify(&self) -> Result<(), QuantError> {
        if self.base_model_root.is_laboratory() || self.quantized_model_root.is_laboratory() {
            return Err(QuantError::IntegrityFailed(
                "laboratory digest refused in quantized model generation".to_owned(),
            ));
        }
        if self.quantized_generation == self.base_generation
            || self.quantized_model_root == self.base_model_root
        {
            return Err(QuantError::GenerationNotSeparated(
                "quantized_generation/root equals base".to_owned(),
            ));
        }
        if self.quantized_weights.is_empty() {
            return Err(QuantError::GenerationNotSeparated(
                "quantized model generation must bind at least one quantized weight tensor"
                    .to_owned(),
            ));
        }
        if self.compatible_kernels.is_empty() {
            return Err(QuantError::GenerationNotSeparated(
                "compatible_kernels must name at least one qualified kernel".to_owned(),
            ));
        }
        let mut seen_kernels = BTreeSet::new();
        for k in &self.compatible_kernels {
            if k.trim().is_empty() || k.len() > MAX_QUANT_LABEL_BYTES {
                return Err(QuantError::InvalidQuantParams(
                    "compatible_kernels entries must be non-blank and <= MAX_QUANT_LABEL_BYTES"
                        .to_owned(),
                ));
            }
            if !seen_kernels.insert(k.as_str()) {
                return Err(QuantError::InvalidQuantParams(format!(
                    "duplicate compatible kernel '{k}'"
                )));
            }
        }
        let mut seen_tensors = BTreeSet::new();
        for w in &self.quantized_weights {
            w.verify_integrity()?;
            if !seen_tensors.insert(w.tensor_name.as_str()) {
                return Err(QuantError::InvalidQuantParams(format!(
                    "duplicate quantized weight tensor '{}'",
                    w.tensor_name
                )));
            }
        }
        let expected = compute_quant_generation_root(
            self.base_model_root,
            self.base_generation,
            self.quantized_generation,
            &self.quantized_weights,
            &self.higher_precision_protected_ops,
            &self.compatible_kernels,
        );
        if expected != self.quantized_model_root {
            return Err(QuantError::ReceiptVerificationFailed(
                "quantized_model_root digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

fn compute_quant_generation_root(
    base_model_root: ContentDigest,
    base_generation: Generation,
    quantized_generation: Generation,
    quantized_weights: &[QuantizedWeightTensor],
    higher_precision_protected_ops: &BTreeSet<OpCode>,
    compatible_kernels: &[String],
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MODEL_QUANT_GENERATION_DOMAIN);
    e.digest(base_model_root);
    e.u64(base_generation.get());
    e.u64(quantized_generation.get());
    e.u64(quantized_weights.len() as u64);
    for w in quantized_weights {
        w.encode_canonical_into(&mut e);
    }
    e.u64(higher_precision_protected_ops.len() as u64);
    for op in higher_precision_protected_ops {
        e.text(op.stable_id());
    }
    e.u64(compatible_kernels.len() as u64);
    for k in compatible_kernels {
        e.text(k);
    }
    ContentDigest::sha256(&e.finish())
}

/// Enforces `MODEL-INV-006` (no mixed score/embedding spaces across model or quantization generations).
pub fn assert_same_score_space(
    lhs_root: ContentDigest,
    lhs_generation: Generation,
    rhs_root: ContentDigest,
    rhs_generation: Generation,
) -> Result<(), QuantError> {
    if lhs_root != rhs_root || lhs_generation != rhs_generation {
        return Err(QuantError::MixedScoreSpace {
            lhs: format!("{}:g{}", lhs_root.to_text(), lhs_generation.get()),
            rhs: format!("{}:g{}", rhs_root.to_text(), rhs_generation.get()),
        });
    }
    Ok(())
}

/// Held-out event-quality, calibration, and throughput metrics measured on a separate eval corpus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuantQualityMetrics {
    /// Number of distinct samples used for quantization parameter calibration.
    pub calibration_sample_count: u64,
    /// Baseline (F32) held-out event AUPRC in parts per million (`0..=1_000_000`).
    pub baseline_auprc_ppm: u32,
    /// Quantized held-out event AUPRC in parts per million (`0..=1_000_000`).
    pub quantized_auprc_ppm: u32,
    /// Baseline rare-class recall in parts per million (`0..=1_000_000`).
    pub baseline_rare_recall_ppm: u32,
    /// Quantized rare-class recall in parts per million (`0..=1_000_000`).
    pub quantized_rare_recall_ppm: u32,
    /// Expected calibration error (ECE) of the quantized generation on held-out data (ppm).
    pub calibration_ece_ppm: u32,
    /// Hard-negative false-positive rate of the quantized generation on held-out data (ppm).
    pub hard_negative_fpr_ppm: u32,
    /// Informational throughput delta in basis points (e.g., `+5000` = +50%). Never waives quality.
    pub throughput_gain_bps: i32,
}

impl QuantQualityMetrics {
    /// Validates all ppm metrics are within `[0, 1_000_000]`.
    pub fn validate(self) -> Result<(), QuantError> {
        for (name, v) in [
            ("baseline_auprc_ppm", self.baseline_auprc_ppm),
            ("quantized_auprc_ppm", self.quantized_auprc_ppm),
            ("baseline_rare_recall_ppm", self.baseline_rare_recall_ppm),
            ("quantized_rare_recall_ppm", self.quantized_rare_recall_ppm),
            ("calibration_ece_ppm", self.calibration_ece_ppm),
            ("hard_negative_fpr_ppm", self.hard_negative_fpr_ppm),
        ] {
            if v > QUANT_PPM_SCALE {
                return Err(QuantError::InvalidMetricRange(format!(
                    "{name}={v} exceeds {QUANT_PPM_SCALE}"
                )));
            }
        }
        Ok(())
    }
}

/// Hard release-gate thresholds governing quantized generation admission (never throughput-only).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QuantQualityGate {
    /// Minimum calibration samples required (`>= 1`).
    pub min_calibration_samples: u64,
    /// Maximum tolerated drop in held-out event AUPRC (ppm).
    pub max_auprc_drop_ppm: u32,
    /// Maximum tolerated drop in rare-class recall (ppm).
    pub max_rare_recall_drop_ppm: u32,
    /// Maximum tolerated held-out calibration ECE (ppm).
    pub max_ece_ppm: u32,
    /// Maximum tolerated held-out hard-negative FPR (ppm).
    pub max_hard_negative_fpr_ppm: u32,
}

impl QuantQualityGate {
    /// Validates minimum calibration sample count (`>= 1`) and ppm ceilings (`<= 1_000_000`).
    pub fn validate(self) -> Result<(), QuantError> {
        if self.min_calibration_samples == 0 {
            return Err(QuantError::InvalidMetricRange(
                "min_calibration_samples must be >= 1".to_owned(),
            ));
        }
        for (name, v) in [
            ("max_auprc_drop_ppm", self.max_auprc_drop_ppm),
            ("max_rare_recall_drop_ppm", self.max_rare_recall_drop_ppm),
            ("max_ece_ppm", self.max_ece_ppm),
            ("max_hard_negative_fpr_ppm", self.max_hard_negative_fpr_ppm),
        ] {
            if v > QUANT_PPM_SCALE {
                return Err(QuantError::InvalidMetricRange(format!(
                    "{name}={v} exceeds {QUANT_PPM_SCALE}"
                )));
            }
        }
        Ok(())
    }
}

impl Default for QuantQualityGate {
    fn default() -> Self {
        Self {
            min_calibration_samples: 128,
            max_auprc_drop_ppm: 10_000,        // <= 1.0% AUPRC drop
            max_rare_recall_drop_ppm: 5_000,   // <= 0.5% rare-class recall drop
            max_ece_ppm: 30_000,               // <= 3.0% ECE
            max_hard_negative_fpr_ppm: 20_000, // <= 2.0% hard-negative FPR
        }
    }
}

/// Explicit gate outcome for a quantized model generation (shadow-first; never silent activation).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuantActivationDecision {
    /// Passed numeric differential, calibration, and held-out event-quality gates; eligible for
    /// shadow evaluation only (separate authorized activation is still required).
    AdmittedForShadow,
    /// Refused because FSS-144/FSS-145 differential conformance did not achieve `QualifiedAgree`.
    RejectedNumericDivergence,
    /// Refused because calibration sample count was below `min_calibration_samples`.
    RejectedCalibrationInsufficient,
    /// Refused because one or more held-out quality/calibration gates regressed (throughput gain
    /// alone cannot waive these gates).
    RejectedQualityRegression {
        /// Ordered list of failed quality gate identifiers.
        failed_gates: Vec<String>,
    },
}

impl QuantActivationDecision {
    /// Stable canonical tag.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::AdmittedForShadow => "admitted_for_shadow",
            Self::RejectedNumericDivergence => "rejected_numeric_divergence",
            Self::RejectedCalibrationInsufficient => "rejected_calibration_insufficient",
            Self::RejectedQualityRegression { .. } => "rejected_quality_regression",
        }
    }
}

/// Canonical calibration and quality-gate receipt for one quantized model generation
/// (`SCHEMA-DOMAIN-MODEL-QUANT-CALIBRATION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QuantizationCalibrationReceipt {
    /// Unquantized parent model root (also serves as mandatory `rollback_root`).
    pub base_model_root: ContentDigest,
    /// Distinct quantized model generation root.
    pub quantized_model_root: ContentDigest,
    /// Unquantized parent generation.
    pub base_generation: Generation,
    /// Distinct quantized generation.
    pub quantized_generation: Generation,
    /// Digest of the sealed calibration corpus (must differ from `held_out_eval_corpus_digest`).
    pub calibration_corpus_digest: ContentDigest,
    /// Digest of the held-out evaluation corpus.
    pub held_out_eval_corpus_digest: ContentDigest,
    /// Bound FSS-144/FSS-145 differential campaign digest.
    pub differential_campaign_digest: ContentDigest,
    /// Bound FSS-144/FSS-145 campaign verdict.
    pub differential_verdict: CampaignVerdict,
    /// Observed quality, calibration, and throughput metrics.
    pub metrics: QuantQualityMetrics,
    /// Governing hard quality gate thresholds.
    pub gate: QuantQualityGate,
    /// Explicit gate verdict (`AdmittedForShadow` or typed rejection).
    pub decision: QuantActivationDecision,
    /// Explicit rollback root (bound to `base_model_root`).
    pub rollback_root: ContentDigest,
    /// Canonical SHA-256 digest under [`MODEL_QUANT_CALIBRATION_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl QuantizationCalibrationReceipt {
    /// Evaluates all calibration, anti-leakage, differential, and held-out quality gates and seals
    /// an independently verifiable calibration receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_and_seal(
        quant_gen: &QuantizedModelGeneration,
        calibration_corpus_digest: ContentDigest,
        held_out_eval_corpus_digest: ContentDigest,
        differential_campaign_digest: ContentDigest,
        differential_verdict: CampaignVerdict,
        metrics: QuantQualityMetrics,
        gate: QuantQualityGate,
    ) -> Result<Self, QuantError> {
        quant_gen.verify()?;
        metrics.validate()?;
        gate.validate()?;
        if calibration_corpus_digest.is_laboratory()
            || held_out_eval_corpus_digest.is_laboratory()
            || differential_campaign_digest.is_laboratory()
        {
            return Err(QuantError::IntegrityFailed(
                "laboratory digest refused in quantization calibration receipt".to_owned(),
            ));
        }
        if calibration_corpus_digest == held_out_eval_corpus_digest {
            return Err(QuantError::CalibrationEvalLeakage);
        }
        let decision = evaluate_decision(differential_verdict, metrics, gate);
        let rollback_root = quant_gen.base_model_root;
        let mut receipt = Self {
            base_model_root: quant_gen.base_model_root,
            quantized_model_root: quant_gen.quantized_model_root,
            base_generation: quant_gen.base_generation,
            quantized_generation: quant_gen.quantized_generation,
            calibration_corpus_digest,
            held_out_eval_corpus_digest,
            differential_campaign_digest,
            differential_verdict,
            metrics,
            gate,
            decision,
            rollback_root,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_calibration_receipt_digest(&receipt);
        Ok(receipt)
    }

    /// Independently verifies anti-leakage, rollback binding, gate decision integrity, and digest.
    pub fn verify(&self) -> Result<(), QuantError> {
        self.metrics.validate()?;
        self.gate.validate()?;
        if self.base_model_root.is_laboratory()
            || self.quantized_model_root.is_laboratory()
            || self.calibration_corpus_digest.is_laboratory()
            || self.held_out_eval_corpus_digest.is_laboratory()
            || self.differential_campaign_digest.is_laboratory()
            || self.rollback_root.is_laboratory()
            || self.receipt_digest.is_laboratory()
        {
            return Err(QuantError::IntegrityFailed(
                "laboratory digest refused in quantization calibration receipt".to_owned(),
            ));
        }
        if self.quantized_generation == self.base_generation
            || self.quantized_model_root == self.base_model_root
        {
            return Err(QuantError::GenerationNotSeparated(
                "quantized generation/root must differ from base".to_owned(),
            ));
        }
        if self.calibration_corpus_digest == self.held_out_eval_corpus_digest {
            return Err(QuantError::CalibrationEvalLeakage);
        }
        if self.rollback_root != self.base_model_root {
            return Err(QuantError::ReceiptVerificationFailed(
                "rollback_root must match base_model_root".to_owned(),
            ));
        }
        let expected_decision =
            evaluate_decision(self.differential_verdict, self.metrics, self.gate);
        if self.decision != expected_decision {
            return Err(QuantError::ReceiptVerificationFailed(format!(
                "decision '{}' contradicts evaluated gate outcome '{}'",
                self.decision.stable_id(),
                expected_decision.stable_id()
            )));
        }
        let expected_digest = compute_calibration_receipt_digest(self);
        if expected_digest != self.receipt_digest {
            return Err(QuantError::ReceiptVerificationFailed(
                "calibration receipt digest mismatch".to_owned(),
            ));
        }
        Ok(())
    }
}

fn evaluate_decision(
    differential_verdict: CampaignVerdict,
    metrics: QuantQualityMetrics,
    gate: QuantQualityGate,
) -> QuantActivationDecision {
    if differential_verdict != CampaignVerdict::QualifiedAgree {
        return QuantActivationDecision::RejectedNumericDivergence;
    }
    if metrics.calibration_sample_count < gate.min_calibration_samples {
        return QuantActivationDecision::RejectedCalibrationInsufficient;
    }
    let mut failed = Vec::new();
    let auprc_drop = metrics
        .baseline_auprc_ppm
        .saturating_sub(metrics.quantized_auprc_ppm);
    if auprc_drop > gate.max_auprc_drop_ppm {
        failed.push(format!(
            "auprc_drop_ppm:{auprc_drop}>{}",
            gate.max_auprc_drop_ppm
        ));
    }
    let rare_drop = metrics
        .baseline_rare_recall_ppm
        .saturating_sub(metrics.quantized_rare_recall_ppm);
    if rare_drop > gate.max_rare_recall_drop_ppm {
        failed.push(format!(
            "rare_recall_drop_ppm:{rare_drop}>{}",
            gate.max_rare_recall_drop_ppm
        ));
    }
    if metrics.calibration_ece_ppm > gate.max_ece_ppm {
        failed.push(format!(
            "calibration_ece_ppm:{}>{}",
            metrics.calibration_ece_ppm, gate.max_ece_ppm
        ));
    }
    if metrics.hard_negative_fpr_ppm > gate.max_hard_negative_fpr_ppm {
        failed.push(format!(
            "hard_negative_fpr_ppm:{}>{}",
            metrics.hard_negative_fpr_ppm, gate.max_hard_negative_fpr_ppm
        ));
    }
    if !failed.is_empty() {
        return QuantActivationDecision::RejectedQualityRegression {
            failed_gates: failed,
        };
    }
    QuantActivationDecision::AdmittedForShadow
}

fn compute_calibration_receipt_digest(r: &QuantizationCalibrationReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(MODEL_QUANT_CALIBRATION_DOMAIN);
    e.digest(r.base_model_root);
    e.digest(r.quantized_model_root);
    e.u64(r.base_generation.get());
    e.u64(r.quantized_generation.get());
    e.digest(r.calibration_corpus_digest);
    e.digest(r.held_out_eval_corpus_digest);
    e.digest(r.differential_campaign_digest);
    e.text(r.differential_verdict.stable_id());
    e.u64(r.metrics.calibration_sample_count);
    e.u32(r.metrics.baseline_auprc_ppm);
    e.u32(r.metrics.quantized_auprc_ppm);
    e.u32(r.metrics.baseline_rare_recall_ppm);
    e.u32(r.metrics.quantized_rare_recall_ppm);
    e.u32(r.metrics.calibration_ece_ppm);
    e.u32(r.metrics.hard_negative_fpr_ppm);
    e.i128(i128::from(r.metrics.throughput_gain_bps));
    e.u64(r.gate.min_calibration_samples);
    e.u32(r.gate.max_auprc_drop_ppm);
    e.u32(r.gate.max_rare_recall_drop_ppm);
    e.u32(r.gate.max_ece_ppm);
    e.u32(r.gate.max_hard_negative_fpr_ppm);
    e.text(r.decision.stable_id());
    if let QuantActivationDecision::RejectedQualityRegression { failed_gates } = &r.decision {
        e.u64(failed_gates.len() as u64);
        for g in failed_gates {
            e.text(g);
        }
    } else {
        e.u64(0);
    }
    e.digest(r.rollback_root);
    ContentDigest::sha256(&e.finish())
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    #[test]
    fn subnormal_calibration_preserves_positive_scale_and_matmul_checks_overflow()
    -> Result<(), QuantError> {
        let tiny = [f32::from_bits(1), -f32::from_bits(1), 0.0, 0.0];
        let qt = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor("t", vec![2, 2], &tiny)?;
        qt.verify_integrity()?;
        let qc =
            QuantizedWeightTensor::calibrate_symmetric_i8_per_channel("c", vec![2, 2], 0, &tiny)?;
        qc.verify_integrity()?;
        let qa = QuantizedWeightTensor::calibrate_asymmetric_u8_per_tensor("a", vec![2, 2], &tiny)?;
        qa.verify_integrity()?;
        let qg = QuantizedWeightTensor::calibrate_groupwise_i4("g", vec![2, 2], 32, &tiny)?;
        qg.verify_integrity()?;

        // Checked overflow on m * k must return Err(InvalidShape) rather than panicking/wrapping.
        let ovf =
            quantized_matmul_f32_weight_only(&[1.0], usize::MAX, 2, &qt, 2, AccumulatorDType::F32);
        assert!(matches!(ovf, Err(QuantError::InvalidShape(_))));
        Ok(())
    }

    #[test]
    fn scale_overflow_dequant_matmul_lab_digests_and_zero_sample_gate_are_refused()
    -> Result<(), QuantError> {
        use fss_core::DigestAlgorithm;

        // 1. Huge finite scale causing f32 overflow on dequantization must fail closed, not return Inf.
        let packed = vec![127_u8, 1_u8, 0_u8, 0_u8];
        let huge_scale = QuantizedWeightTensor {
            tensor_name: "overflow.w".to_owned(),
            scheme: QuantScheme::SymmetricInt8PerTensor,
            shape: vec![2, 2],
            scales_f32_bits: vec![f32::MAX.to_bits()],
            zero_points: vec![0],
            accumulator_dtype: AccumulatorDType::F32,
            output_dtype: DType::F32,
            saturation_policy: SaturationPolicy::SaturateClamped,
            packed_format_version: PACKED_QUANT_FORMAT_VERSION_V1,
            packed_digest: ContentDigest::sha256(&packed),
            packed_bytes: packed,
            source_f32_digest: ContentDigest::sha256(b"src"),
        };
        assert!(matches!(
            huge_scale.dequantize_to_f32(),
            Err(QuantError::NonFiniteInput { index: 0, .. })
        ));

        // 2. MatMul overflow to Inf must fail closed.
        let unit = QuantizedWeightTensor::calibrate_symmetric_i8_per_tensor(
            "unit.w",
            vec![2, 2],
            &[1.0, 1.0, 1.0, 1.0],
        )?;
        let big_lhs = [f32::MAX, f32::MAX, 0.0, 0.0];
        assert!(matches!(
            quantized_matmul_f32_weight_only(&big_lhs, 2, 2, &unit, 2, AccumulatorDType::F32),
            Err(QuantError::NonFiniteInput { index: 0, .. })
        ));

        // 3. Laboratory digests refused in weight tensor, generation, and calibration receipt.
        let lab = ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xBB; 32]);
        let mut lab_w = unit.clone();
        lab_w.source_f32_digest = lab;
        assert!(matches!(
            lab_w.verify_integrity(),
            Err(QuantError::IntegrityFailed(_))
        ));
        assert!(matches!(
            QuantizedModelGeneration::seal(
                lab,
                Generation(1),
                Generation(2),
                vec![unit.clone()],
                BTreeSet::new(),
                vec!["k.v1".to_owned()],
            ),
            Err(QuantError::IntegrityFailed(_))
        ));

        // 4. QuantizedModelGeneration::verify refuses empty weights/kernels and blank kernels.
        let base_root = ContentDigest::sha256(b"base:f32");
        let qgen = QuantizedModelGeneration::seal(
            base_root,
            Generation(1),
            Generation(2),
            vec![unit],
            BTreeSet::new(),
            vec!["k.v1".to_owned()],
        )?;
        let mut empty_w = qgen.clone();
        empty_w.quantized_weights.clear();
        assert!(matches!(
            empty_w.verify(),
            Err(QuantError::GenerationNotSeparated(_))
        ));

        // 5. QuantQualityGate rejects min_calibration_samples == 0 and ppm > 1_000_000.
        let metrics = QuantQualityMetrics {
            calibration_sample_count: 0,
            baseline_auprc_ppm: 900_000,
            quantized_auprc_ppm: 900_000,
            baseline_rare_recall_ppm: 900_000,
            quantized_rare_recall_ppm: 900_000,
            calibration_ece_ppm: 10_000,
            hard_negative_fpr_ppm: 5_000,
            throughput_gain_bps: 1_000,
        };
        let zero_gate = QuantQualityGate {
            min_calibration_samples: 0,
            ..QuantQualityGate::default()
        };
        assert!(matches!(
            QuantizationCalibrationReceipt::evaluate_and_seal(
                &qgen,
                ContentDigest::sha256(b"cal"),
                ContentDigest::sha256(b"eval"),
                ContentDigest::sha256(b"diff"),
                CampaignVerdict::QualifiedAgree,
                metrics,
                zero_gate,
            ),
            Err(QuantError::InvalidMetricRange(_))
        ));
        assert!(matches!(
            QuantizationCalibrationReceipt::evaluate_and_seal(
                &qgen,
                lab,
                ContentDigest::sha256(b"eval"),
                ContentDigest::sha256(b"diff"),
                CampaignVerdict::QualifiedAgree,
                metrics,
                QuantQualityGate::default(),
            ),
            Err(QuantError::IntegrityFailed(_))
        ));
        Ok(())
    }
}
