#![forbid(unsafe_code)]
//! H.265 Main10 VUI HDR/SDR colourimetry provenance and fail-closed tone-mapping guard
//! (`RC-98`, `RC-T91`, `GOAL-013`).
//!
//! Preserves exact VUI `colour_primaries`, `transfer_characteristics`, `matrix_coeffs`, and
//! 10-bit sample provenance on decoded HEVC pictures, and refuses silent HDR (ST.2084 PQ=16
//! or HLG=18) truncation into an SDR BT.601/BT.709 detector path unless an explicit
//! [`ToneMapContract`] is declared.

use core::fmt;

use crate::{ColorDescription, Picture, VideoSignal};

/// ITU-T H.273 `transfer_characteristics` code for BT.709 SDR.
pub const TRANSFER_BT709: u8 = 1;
/// ITU-T H.273 `transfer_characteristics` code for BT.601 / SMPTE 170M SDR.
pub const TRANSFER_BT601: u8 = 6;
/// ITU-T H.273 `transfer_characteristics` code for SMPTE ST 2084 (HDR10 / PQ).
pub const TRANSFER_ST2084_PQ: u8 = 16;
/// ITU-T H.273 `transfer_characteristics` code for ARIB STD-B67 (HLG).
pub const TRANSFER_HLG: u8 = 18;

/// Classified electro-optical transfer function parsed from HEVC SPS VUI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HdrTransferKind {
    /// Standard dynamic range BT.709 (`transfer_characteristics == 1`).
    SdrBt709,
    /// Standard dynamic range BT.601 (`transfer_characteristics == 6`).
    SdrBt601,
    /// High dynamic range SMPTE ST 2084 Perceptual Quantizer (`transfer_characteristics == 16`).
    HdrPqSt2084,
    /// High dynamic range Hybrid Log-Gamma (`transfer_characteristics == 18`).
    HdrHlg,
    /// Unspecified or other ITU-T H.273 transfer code.
    Other(u8),
}

impl HdrTransferKind {
    /// Classifies a raw ITU-T H.273 `transfer_characteristics` code.
    #[must_use]
    pub const fn from_vui_code(code: u8) -> Self {
        match code {
            TRANSFER_BT709 => Self::SdrBt709,
            TRANSFER_BT601 => Self::SdrBt601,
            TRANSFER_ST2084_PQ => Self::HdrPqSt2084,
            TRANSFER_HLG => Self::HdrHlg,
            other => Self::Other(other),
        }
    }

    /// Returns `true` for high-dynamic-range transfer functions (PQ or HLG) that must NEVER be
    /// silently truncated into 8-bit SDR detector inputs.
    #[must_use]
    pub const fn is_hdr(self) -> bool {
        matches!(self, Self::HdrPqSt2084 | Self::HdrHlg)
    }
}

/// Explicit color-transform / tone-mapping contract required when converting a decoded picture
/// to 8-bit RGB for downstream SDR detectors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ToneMapContract {
    /// Fail-closed default: permit SDR (8-bit or 10-bit BT.709/BT.601) and REFUSE HDR PQ/HLG
    /// rather than silently truncating HDR samples into SDR.
    NoneRefuseHdrToSdr,
    /// Explicit deterministic Reinhard-bounded PQ-to-SDR mapping with provenance recorded.
    ExplicitPqToSdr,
    /// Explicit deterministic HLG-to-SDR mapping with provenance recorded.
    ExplicitHlgToSdr,
}

/// Exact bit-depth and VUI color-space provenance attached to a decoded HEVC picture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Main10ColorProvenance {
    /// Native decoded bit depth (`8` for Main, `10` for Main10 4:2:0).
    pub bit_depth: u8,
    /// Chroma subsampling is always 4:2:0 for admitted Main/Main10 streams.
    pub chroma_420: bool,
    /// VUI `video_full_range_flag` (defaults to `false` / limited range when VUI absent).
    pub full_range: bool,
    /// Raw VUI `colour_primaries` (`2` = unspecified when absent).
    pub colour_primaries: u8,
    /// Raw VUI `transfer_characteristics` (`2` = unspecified when absent).
    pub transfer_characteristics: u8,
    /// Raw VUI `matrix_coeffs` (`2` = unspecified when absent).
    pub matrix_coeffs: u8,
    /// Classified HDR/SDR transfer family.
    pub transfer_kind: HdrTransferKind,
    /// Explicit tone-map contract applied (if converted to SDR RGB).
    pub applied_tone_map: Option<ToneMapContract>,
}

impl Main10ColorProvenance {
    /// Builds provenance from a decoded bit depth and optional SPS VUI [`VideoSignal`].
    #[must_use]
    pub const fn from_signal(bit_depth: u8, signal: Option<VideoSignal>) -> Self {
        match signal {
            Some(sig) => match sig.color {
                Some(ColorDescription {
                    primaries,
                    transfer,
                    matrix,
                }) => Self {
                    bit_depth,
                    chroma_420: true,
                    full_range: sig.full_range,
                    colour_primaries: primaries,
                    transfer_characteristics: transfer,
                    matrix_coeffs: matrix,
                    transfer_kind: HdrTransferKind::from_vui_code(transfer),
                    applied_tone_map: None,
                },
                None => Self {
                    bit_depth,
                    chroma_420: true,
                    full_range: sig.full_range,
                    colour_primaries: 2,
                    transfer_characteristics: 2,
                    matrix_coeffs: 2,
                    transfer_kind: HdrTransferKind::Other(2),
                    applied_tone_map: None,
                },
            },
            None => Self {
                bit_depth,
                chroma_420: true,
                full_range: false,
                colour_primaries: 2,
                transfer_characteristics: 2,
                matrix_coeffs: 2,
                transfer_kind: HdrTransferKind::Other(2),
                applied_tone_map: None,
            },
        }
    }
}

/// Fail-closed errors from HDR/Main10 color-space provenance enforcement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HdrProvenanceError {
    /// Refused to silently truncate an HDR PQ/HLG picture into an 8-bit SDR detector input
    /// without an explicit matching [`ToneMapContract`].
    SilentHdrTruncationRefused {
        /// Native decoded sample bit depth (`10`).
        bit_depth: u8,
        /// Raw ITU-T H.273 `transfer_characteristics` code (`16` = PQ, `18` = HLG).
        transfer_characteristics: u8,
        /// Classified HDR transfer kind.
        transfer_kind: HdrTransferKind,
    },
    /// Supplied tone-mapping contract does not match the stream's VUI transfer function.
    ToneMapContractMismatch {
        /// Transfer kind observed in the stream's SPS VUI.
        expected: HdrTransferKind,
        /// Mismatched contract supplied by caller.
        supplied: ToneMapContract,
    },
}

impl fmt::Display for HdrProvenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SilentHdrTruncationRefused {
                bit_depth,
                transfer_characteristics,
                transfer_kind,
            } => write!(
                f,
                "ERR-HEVC-HDR-TRUNCATION-001: refused silent {bit_depth}-bit HDR ({transfer_kind:?}, transfer={transfer_characteristics}) truncation into SDR detector path without explicit ToneMapContract"
            ),
            Self::ToneMapContractMismatch { expected, supplied } => write!(
                f,
                "ERR-HEVC-HDR-CONTRACT-001: tone-map contract {supplied:?} does not match stream transfer {expected:?}"
            ),
        }
    }
}

impl std::error::Error for HdrProvenanceError {}

/// Extracts exact [`Main10ColorProvenance`] from a decoded [`Picture`].
#[must_use]
pub fn picture_color_provenance(picture: &Picture) -> Main10ColorProvenance {
    Main10ColorProvenance::from_signal(picture.bit_depth(), picture.video_signal())
}

/// Validates HDR/SDR transfer provenance against `contract` and produces an explicit SDR 8-bit
/// luma-weighted RGB projection ONLY when permitted by `contract` (failing closed on untoned
/// PQ/HLG streams!).
pub fn convert_picture_for_sdr_detector(
    picture: &Picture,
    contract: ToneMapContract,
) -> Result<(Vec<u8>, Main10ColorProvenance), HdrProvenanceError> {
    let mut prov = picture_color_provenance(picture);
    match (prov.transfer_kind, contract) {
        (HdrTransferKind::HdrPqSt2084, ToneMapContract::NoneRefuseHdrToSdr)
        | (HdrTransferKind::HdrHlg, ToneMapContract::NoneRefuseHdrToSdr) => {
            return Err(HdrProvenanceError::SilentHdrTruncationRefused {
                bit_depth: prov.bit_depth,
                transfer_characteristics: prov.transfer_characteristics,
                transfer_kind: prov.transfer_kind,
            });
        }
        (HdrTransferKind::HdrPqSt2084, ToneMapContract::ExplicitPqToSdr)
        | (HdrTransferKind::HdrHlg, ToneMapContract::ExplicitHlgToSdr) => {}
        (kind, ToneMapContract::ExplicitPqToSdr)
        | (kind, ToneMapContract::ExplicitHlgToSdr) => {
            return Err(HdrProvenanceError::ToneMapContractMismatch {
                expected: kind,
                supplied: contract,
            });
        }
        _ => {}
    }

    prov.applied_tone_map = Some(contract);

    // Select ITU-R matrix coefficients matching VUI matrix_coeffs (BT.601, BT.2020, or BT.709).
    let (kr_cr, kg_cb, kg_cr, kb_cb): (f32, f32, f32, f32) = match prov.matrix_coeffs {
        5 | 6 => (1.402, 0.344136, 0.714136, 1.772),       // BT.601
        9 => (1.4746, 0.164553, 0.571353, 1.8814),         // BT.2020 NCL
        _ => (1.5748, 0.187324, 0.468124, 1.8556),         // BT.709 default
    };

    // Produce deterministic 8-bit RGB from the picture's 10-bit or 8-bit planes with exact
    // provenance attached and bounds-checked sample indexing.
    let w = picture.width() as usize;
    let h = picture.height() as usize;
    let cw = w.div_ceil(2);
    let mut rgb = Vec::with_capacity(w.saturating_mul(h).saturating_mul(3));

    if let (Some(y10), Some(cb10), Some(cr10)) = (
        picture.luma_10bit(),
        picture.cb_10bit(),
        picture.cr_10bit(),
    ) {
        for row in 0..h {
            let crow = row / 2;
            for col in 0..w {
                let ccol = col / 2;
                let y_s = f32::from(y10.get(row * w + col).copied().unwrap_or(0));
                let cb_s = f32::from(cb10.get(crow * cw + ccol).copied().unwrap_or(512));
                let cr_s = f32::from(cr10.get(crow * cw + ccol).copied().unwrap_or(512));
                let (y_raw, cb_raw, cr_raw) = if prov.full_range {
                    (y_s / 1023.0, cb_s / 1023.0 - 0.5, cr_s / 1023.0 - 0.5)
                } else {
                    (
                        ((y_s - 64.0) / 876.0).clamp(0.0, 1.0),
                        (cb_s - 512.0) / 896.0,
                        (cr_s - 512.0) / 896.0,
                    )
                };
                // Deterministic tone compression when explicitly requested for HDR.
                let y_lin = match contract {
                    ToneMapContract::ExplicitPqToSdr => {
                        let v = y_raw.clamp(0.0, 1.0);
                        (v * 2.0) / (1.0 + v)
                    }
                    ToneMapContract::ExplicitHlgToSdr => y_raw.clamp(0.0, 1.0).powf(0.85),
                    ToneMapContract::NoneRefuseHdrToSdr => y_raw.clamp(0.0, 1.0),
                };
                let r = ((y_lin + kr_cr * cr_raw).clamp(0.0, 1.0) * 255.0).round() as u8;
                let g = ((y_lin - kg_cb * cb_raw - kg_cr * cr_raw).clamp(0.0, 1.0) * 255.0)
                    .round() as u8;
                let b = ((y_lin + kb_cb * cb_raw).clamp(0.0, 1.0) * 255.0).round() as u8;
                rgb.push(r);
                rgb.push(g);
                rgb.push(b);
            }
        }
    } else {
        let y8 = picture.luma();
        let cb8 = picture.cb();
        let cr8 = picture.cr();
        for row in 0..h {
            let crow = row / 2;
            for col in 0..w {
                let ccol = col / 2;
                let y_s = f32::from(y8.get(row * w + col).copied().unwrap_or(0));
                let cb_s = f32::from(cb8.get(crow * cw + ccol).copied().unwrap_or(128));
                let cr_s = f32::from(cr8.get(crow * cw + ccol).copied().unwrap_or(128));
                let (y_v, cb_v, cr_v) = if prov.full_range {
                    (y_s / 255.0, cb_s / 255.0 - 0.5, cr_s / 255.0 - 0.5)
                } else {
                    (
                        ((y_s - 16.0) / 219.0).clamp(0.0, 1.0),
                        (cb_s - 128.0) / 224.0,
                        (cr_s - 128.0) / 224.0,
                    )
                };
                let r = ((y_v + kr_cr * cr_v).clamp(0.0, 1.0) * 255.0).round() as u8;
                let g = ((y_v - kg_cb * cb_v - kg_cr * cr_v).clamp(0.0, 1.0) * 255.0).round() as u8;
                let b = ((y_v + kb_cb * cb_v).clamp(0.0, 1.0) * 255.0).round() as u8;
                rgb.push(r);
                rgb.push(g);
                rgb.push(b);
            }
        }
    }

    Ok((rgb, prov))
}
