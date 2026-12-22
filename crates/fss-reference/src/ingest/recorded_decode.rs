#![forbid(unsafe_code)]
//! Canonical JPEG decoding of retained source, with restart-safe derived publications.
//!
//! The operator-authorized deployment is the I/O boundary. The production codec owns all JPEG
//! semantics. This module only binds its complete output to retained source custody and the
//! original capsule; it does not infer colour interpretation, orientation, timestamps or coverage.
//! Binary format ownership and recovery rules are in docs/RETAINED_DECODE_WORKFLOW.md.
//! Retained H.264 Annex-B imports decode through [`h264`], which binds each reconstructed
//! picture to the same custody but, being inter-predicted, decodes contiguous IDR-led ranges.
//! Retained H.265 (`hevc`) imports decode the same way through [`h265`], from IRAP-led ranges.
//!
//! Every path applies the sensor's current retained privacy mask
//! ([`super::privacy_mask`]) to the decoded planes before anything else sees them: the retained
//! luma, the PGM export and every consumer receive masked pixels only, and every receipt binds
//! the mask policy digest or the explicit no-policy marker. The mask binding is part of the
//! decode identity, so a policy change starts a new lineage; a decode retained under another
//! binding is refused as unmasked access, never served.

use std::collections::BTreeSet;
use std::fmt;

pub use fss_codec_mjpeg::{ComponentInterpretation, DecodeBudget, DecodeLimits};
use fss_codec_mjpeg::{
    DecodeError, DecodeReceipt, decode_luma, decode_luma_for_identity, decoder_identity,
    decoder_identity_for_frame, progressive_decoder_identity,
};
use fss_core::{
    BatchId, CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, DigestAlgorithm, EvidenceDelta, LedgerAnchor, ObjectId, Plane, SensorCapsule,
};
use fss_object::{ObjectError, ObjectManifest, SpoolError};
use fss_publication::{LocalPublicationError, SlotName};

use super::privacy_mask::{
    MaskBinding, PrivacyMaskError, binding_digest, current_mask, decode_marker, encode_marker,
    superseded_bindings,
};
use super::retained::SourceReadBudget;
use super::{FileIngestError, RetainedFileImport, RetainedReadLimits};
use crate::retained_source::RetainedSource;
use crate::{ReferenceDeployment, ReferenceError, ReplayCx};

/// Receipt format owned by the retained-media composition, not a second JPEG implementation.
pub const RECORDED_DECODE_DOMAIN: &str = "fss.recorded_luma_receipt.v2";
/// Maximum canonical receipt allocation; receipts contain identities, not pixel arrays.
pub const MAX_RECORDED_DECODE_RECEIPT_BYTES: usize = 4_096;
/// Boundary after decode, before any derived object is staged.
pub const STAGE_RECORDED_DECODE: &str = "recorded_decode:decoded";
/// Boundary after root publication, before final decode-receipt authority.
pub const STAGE_RECORDED_DECODE_COMMIT: &str = "recorded_decode:commit_receipt";

/// Explicit source selection, format interpretation, and independent read/decode bounds.
#[derive(Clone, Debug)]
pub struct RecordedDecodeRequest {
    /// Exact completed import, never a path or an implicit latest recording.
    pub import_identity: ContentDigest,
    /// Zero-based source segment in the immutable import manifest.
    pub segment_index: usize,
    /// Operator-supplied source contract; the decoder refuses inconsistent component layouts.
    pub interpretation: ComponentInterpretation,
    /// Custody-read ceilings, including the returned compressed segment.
    pub read_limits: RetainedReadLimits,
    /// Codec ceilings, validated before reading the compressed segment.
    pub decode_limits: DecodeLimits,
}

/// Typed refusal; unsuccessful decoding never returns partial pixels.
#[derive(Debug)]
pub enum RecordedDecodeError {
    /// Source media format is not admitted by the requested decode operation.
    UnsupportedMedia,
    /// A completed, currently published decode does not exist for this exact request.
    Unavailable,
    /// Receipt, source, publication or dimensions disagree.
    InvalidReceipt,
    /// Retained source custody disagrees with the capsule it is decoded for: the capsule's
    /// source digest or byte count differs from the import's span metadata, or the reassembled
    /// span bytes do not hash to the capsule's source digest. Checked before any codec work;
    /// nothing is decoded, staged or receipted (fss-2h5zq.41).
    CustodyMismatch,
    /// A caller bound or a hard receipt/image bound was exceeded.
    Limit,
    /// Owner cancellation was observed at a composition boundary.
    Cancelled,
    /// Retained source recovery or reading failed.
    Source(Box<FileIngestError>),
    /// The canonical production codec refused the image.
    Codec(DecodeError),
    /// A shared semantic contract failed.
    Contract(ContractError),
    /// Deployment authority or custody failed.
    Reference(ReferenceError),
    /// The immutable manifest is invalid.
    Object(ObjectError),
    /// Root-last publication failed.
    Publication(LocalPublicationError),
    /// A stored object could not be verified or read.
    Spool(SpoolError),
    /// The operator's component interpretation contradicts the media (admitted H.264 and H.265
    /// are always YCbCr 4:2:0; there is no monochrome coding to call `gray`).
    InterpretationMismatch,
    /// The requested H.264 range does not begin with an IDR access unit, so its first picture
    /// would predict from references the range does not contain.
    H264RangeNotIdr {
        /// Zero-based segment that was requested as the range start.
        segment: usize,
    },
    /// A retained source gap lies inside the requested H.264 range; inter prediction cannot
    /// bridge omitted bytes, so the range is refused instead of concealed.
    H264SourceGap {
        /// First segment inside the range whose predecessor bytes are missing.
        segment: usize,
    },
    /// A retained access unit completed zero or several pictures.
    H264AccessUnit {
        /// Offending zero-based segment.
        segment: usize,
    },
    /// The canonical H.264 decoder refused the stream (including unsupported profiles/tools).
    H264(fss_codec_h264::DecodeError),
    /// The requested H.265 range does not begin with an IRAP (IDR, CRA or BLA) access unit, so
    /// its first picture would predict from references the range does not contain.
    H265RangeNotIrap {
        /// Zero-based segment that was requested as the range start.
        segment: usize,
    },
    /// A retained source gap lies inside the requested H.265 range; inter prediction cannot
    /// bridge omitted bytes, so the range is refused instead of concealed.
    H265SourceGap {
        /// First segment inside the range whose predecessor bytes are missing.
        segment: usize,
    },
    /// A retained H.265 access unit completed zero or several pictures (other than a RASL
    /// picture the codec skips after a leading CRA/BLA), or a decoded picture was never output.
    H265AccessUnit {
        /// Offending zero-based segment.
        segment: usize,
    },
    /// The canonical H.265 decoder refused the stream (including unsupported profiles/tools).
    H265(fss_codec_h265::DecodeError),
    /// The sensor's privacy mask could not be resolved or applied, or the request would serve
    /// pixels it does not mask; nothing unmasked is returned.
    PrivacyMask(PrivacyMaskError),
}

/// Registered stable error identities (registries/ERRORS.md) for decode refusals.
impl RecordedDecodeError {
    /// Machine identity of this refusal; human text may change without changing it.
    #[must_use]
    pub fn stable_id(&self) -> &'static str {
        match self {
            Self::UnsupportedMedia => "ERR-DECODE-UNSUPPORTED-MEDIA-001",
            Self::InterpretationMismatch => "ERR-DECODE-INTERPRETATION-001",
            Self::H264RangeNotIdr { .. } => "ERR-DECODE-H264-RANGE-NOT-IDR-001",
            Self::H264SourceGap { .. } => "ERR-DECODE-H264-RANGE-GAP-001",
            Self::H264(fss_codec_h264::DecodeError::Unsupported(_)) => {
                "ERR-DECODE-H264-UNSUPPORTED-001"
            }
            Self::H265RangeNotIrap { .. } => "ERR-DECODE-H265-RANGE-NOT-IRAP-001",
            Self::H265SourceGap { .. } => "ERR-DECODE-H265-RANGE-GAP-001",
            Self::H265(fss_codec_h265::DecodeError::Unsupported(_)) => {
                "ERR-DECODE-H265-UNSUPPORTED-001"
            }
            Self::Cancelled | Self::Codec(DecodeError::Cancelled) => "ERR-DECODE-CANCELLED-001",
            Self::Source(source) => match source.as_ref() {
                FileIngestError::CancellationRequested { .. } => "ERR-DECODE-CANCELLED-001",
                FileIngestError::RetainedReadLimit
                | FileIngestError::SpoolCapacityExceeded { .. } => "ERR-DECODE-BOUNDS-001",
                FileIngestError::EvidenceDeleted { .. }
                | FileIngestError::DeletedMediaMember { .. } => "ERR-EVIDENCE-DELETED-001",
                FileIngestError::Spool(error)
                | FileIngestError::LocalPublication(LocalPublicationError::Spool(error)) => {
                    match error {
                        SpoolError::DigestMismatch { .. }
                        | SpoolError::Corrupt {
                            kind:
                                fss_object::CorruptionKind::ContentDigestMismatch { .. }
                                | fss_object::CorruptionKind::NameDigestMismatch { .. },
                            ..
                        } => "ERR-DECODE-CUSTODY-MISMATCH-001",
                        SpoolError::ObjectTooLarge { .. }
                        | SpoolError::ReadBudgetExceeded { .. }
                        | SpoolError::Corrupt {
                            kind: fss_object::CorruptionKind::DeclaredLengthExceedsLimit { .. },
                            ..
                        } => "ERR-DECODE-BOUNDS-001",
                        _ => "ERR-DECODE-SOURCE-UNAVAILABLE-001",
                    }
                }
                _ => "ERR-DECODE-SOURCE-UNAVAILABLE-001",
            },
            Self::Limit
            | Self::Codec(DecodeError::Limit | DecodeError::BudgetExhausted)
            | Self::H264(fss_codec_h264::DecodeError::Limit)
            | Self::H265(fss_codec_h265::DecodeError::Limit) => "ERR-DECODE-BOUNDS-001",
            Self::Unavailable => "ERR-DECODE-SOURCE-UNAVAILABLE-001",
            Self::CustodyMismatch => "ERR-DECODE-CUSTODY-MISMATCH-001",
            Self::PrivacyMask(error) => error.stable_id(),
            _ => "ERR-DECODE-001",
        }
    }
}

impl fmt::Display for RecordedDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMedia => f.write_str("recorded decode operation does not admit this media format (single-frame decode is JPEG/MJPEG; annexb uses H.264 and hevc uses H.265 range decode)"),
            Self::Unavailable => f.write_str("completed recorded decode unavailable"),
            Self::InvalidReceipt => f.write_str("recorded decode provenance or receipt mismatch"),
            Self::CustodyMismatch => f.write_str("retained source bytes or span metadata disagree with the capsule source digest; nothing was decoded"),
            Self::Limit => f.write_str("recorded decode bound exceeded"),
            Self::Cancelled => f.write_str("recorded decode cancelled"),
            Self::Source(e) => write!(f, "recorded source: {e}"),
            Self::Codec(e) => write!(f, "recorded JPEG: {e}"),
            Self::Contract(e) => write!(f, "recorded decode contract: {e}"),
            Self::Reference(e) => write!(f, "recorded decode deployment: {e}"),
            Self::Object(e) => write!(f, "recorded decode manifest: {e}"),
            Self::Publication(e) => write!(f, "recorded decode publication: {e}"),
            Self::Spool(e) => write!(f, "recorded decode custody: {e}"),
            Self::InterpretationMismatch => f.write_str("component interpretation contradicts the media"),
            Self::H264RangeNotIdr { segment } => write!(f, "recorded H.264 range must start at an IDR access unit; segment {segment} is not one"),
            Self::H264SourceGap { segment } => write!(f, "recorded H.264 range crosses a source gap before segment {segment}"),
            Self::H264AccessUnit { segment } => write!(f, "recorded H.264 segment {segment} did not complete exactly one picture"),
            Self::H264(e) => write!(f, "recorded H.264: {e}"),
            Self::H265RangeNotIrap { segment } => write!(f, "recorded H.265 range must start at an IRAP (IDR, CRA or BLA) access unit; segment {segment} is not one"),
            Self::H265SourceGap { segment } => write!(f, "recorded H.265 range crosses a source gap before segment {segment}"),
            Self::H265AccessUnit { segment } => write!(f, "recorded H.265 segment {segment} did not complete exactly one output picture"),
            Self::H265(e) => write!(f, "recorded H.265: {e}"),
            Self::PrivacyMask(e) => write!(f, "recorded decode privacy mask: {e}"),
        }
    }
}
impl std::error::Error for RecordedDecodeError {}
macro_rules! conversion {
    ($source:ty, $variant:ident) => {
        impl From<$source> for RecordedDecodeError {
            fn from(error: $source) -> Self {
                Self::$variant(error.into())
            }
        }
    };
}
conversion!(FileIngestError, Source);
conversion!(DecodeError, Codec);
conversion!(ContractError, Contract);
conversion!(ReferenceError, Reference);
conversion!(ObjectError, Object);
conversion!(LocalPublicationError, Publication);
conversion!(SpoolError, Spool);
conversion!(fss_codec_h264::DecodeError, H264);
conversion!(fss_codec_h265::DecodeError, H265);
conversion!(PrivacyMaskError, PrivacyMask);

fn checkpoint(cx: &ReplayCx, stage: &'static str) -> Result<(), RecordedDecodeError> {
    cx.checkpoint(stage)
        .map_err(|_| RecordedDecodeError::Cancelled)
}

pub(crate) fn validate_limits(limits: DecodeLimits) -> Result<(), RecordedDecodeError> {
    if limits.maximum_bytes == 0
        || limits.maximum_bytes > 16 * 1024 * 1024
        || limits.maximum_dimension == 0
        || limits.maximum_dimension > 4096
        || limits.maximum_pixels == 0
        || limits.maximum_pixels > 4_194_304
        || limits.maximum_markers == 0
        || limits.maximum_markers > 4096
    {
        return Err(RecordedDecodeError::Limit);
    }
    Ok(())
}

/// True when every axis of `limits` is the codec's hard ceiling (the `DecodeLimits` default):
/// no admitted limits are wider, so a frame decodable under any limits is decodable under these.
fn at_codec_ceilings(limits: DecodeLimits) -> bool {
    let ceiling = DecodeLimits::default();
    limits.maximum_bytes == ceiling.maximum_bytes
        && limits.maximum_dimension == ceiling.maximum_dimension
        && limits.maximum_pixels == ceiling.maximum_pixels
        && limits.maximum_markers == ceiling.maximum_markers
}

fn sha(bytes: [u8; 32]) -> ContentDigest {
    ContentDigest::new(DigestAlgorithm::Sha256, bytes)
}
fn hex(digest: ContentDigest) -> String {
    digest
        .bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
fn interpretation_tag(value: ComponentInterpretation) -> u8 {
    match value {
        ComponentInterpretation::Grayscale => 0,
        ComponentInterpretation::YCbCr => 1,
    }
}
fn key(
    import_root: ContentDigest,
    segment: u64,
    decoder: [u8; 32],
    interpretation: ComponentInterpretation,
    mask: ContentDigest,
) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text("fss.recorded_luma_key.v2");
    e.digest(import_root);
    e.u64(segment);
    e.digest(sha(decoder));
    e.u8(interpretation_tag(interpretation));
    e.digest(mask);
    ContentDigest::sha256(&e.finish())
}
fn slot(identity: ContentDigest) -> Result<SlotName, RecordedDecodeError> {
    SlotName::parse(&format!("fd-{}", hex(identity)))
        .map_err(|_| RecordedDecodeError::InvalidReceipt)
}
fn batch_id(identity: ContentDigest) -> Result<BatchId, RecordedDecodeError> {
    Ok(BatchId::parse(format!(
        "batch:recorded-decode:{}",
        hex(identity)
    ))?)
}

/// Complete immutable source-to-luma provenance. A checksum alone is not publisher authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedDecodeReceipt {
    import_identity: ContentDigest,
    import_root: ContentDigest,
    manifest_digest: ContentDigest,
    source_anchor: LedgerAnchor,
    segment_index: u64,
    source_offset: u64,
    capsule_digest: ContentDigest,
    capsule: SensorCapsule,
    width: u32,
    height: u32,
    codec: DecodeReceipt,
    work_units: u64,
    mask_policy: Option<ContentDigest>,
}

impl RecordedDecodeReceipt {
    /// Exact derived identity; admission ceilings do not change successfully decoded pixels.
    #[must_use]
    pub fn identity(&self) -> ContentDigest {
        key(
            self.import_root,
            self.segment_index,
            self.codec.decoder,
            self.codec.interpretation,
            binding_digest(self.mask_policy),
        )
    }
    /// Retained privacy mask policy applied to the luma, or `None`: the explicit no-policy
    /// marker (the sensor had no retained policy; pixels are unmasked).
    #[must_use]
    pub fn mask_policy(&self) -> Option<ContentDigest> {
        self.mask_policy
    }
    /// Mask binding digest bound into [`Self::identity`].
    #[must_use]
    pub fn mask_binding(&self) -> ContentDigest {
        binding_digest(self.mask_policy)
    }
    /// Original source capsule, including conservative capture interval and clock basis.
    #[must_use]
    pub fn capsule(&self) -> &SensorCapsule {
        &self.capsule
    }
    /// Coded width and height; no orientation or geometric transform has been applied.
    #[must_use]
    pub fn dimensions(&self) -> [u32; 2] {
        [self.width, self.height]
    }
    /// Accounting and identities from the canonical codec. `luma_sha256` is the digest of the
    /// published (masked, when a policy applies) luma plane, never of pixels a mask removed.
    #[must_use]
    pub fn codec(&self) -> DecodeReceipt {
        self.codec
    }
    /// Successful codec work units, not elapsed time or CPU/energy measurements.
    #[must_use]
    pub fn work_units(&self) -> u64 {
        self.work_units
    }
    /// Import completion anchor, not the later publication anchor of the decoded derivative.
    #[must_use]
    pub fn source_anchor(&self) -> &LedgerAnchor {
        &self.source_anchor
    }
    /// Exact import identity.
    #[must_use]
    pub fn import_identity(&self) -> ContentDigest {
        self.import_identity
    }
    /// Original immutable segment index.
    #[must_use]
    pub fn segment_index(&self) -> u64 {
        self.segment_index
    }
    /// Canonical receipt bytes under a bounded, versioned format.
    pub fn encoded(&self) -> Result<Vec<u8>, RecordedDecodeError> {
        self.validate()?;
        let bytes = self.try_canonical_bytes()?;
        if bytes.len() > MAX_RECORDED_DECODE_RECEIPT_BYTES {
            return Err(RecordedDecodeError::Limit);
        }
        Ok(bytes)
    }
    /// Content address for the complete receipt, including source timing and codec accounting.
    pub fn digest(&self) -> Result<ContentDigest, RecordedDecodeError> {
        Ok(ContentDigest::sha256(&self.encoded()?))
    }
    /// Decodes an authority-addressed v1 receipt; unknown versions, truncation and suffixes fail.
    pub fn decode(bytes: &[u8], expected: ContentDigest) -> Result<Self, RecordedDecodeError> {
        if bytes.len() > MAX_RECORDED_DECODE_RECEIPT_BYTES {
            return Err(RecordedDecodeError::Limit);
        }
        if ContentDigest::sha256(bytes) != expected {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let mut d = CanonicalDecoder::new(bytes);
        if d.bytes()? != b"FSSYREC2" || d.u32()? != 2 || d.text()? != RECORDED_DECODE_DOMAIN {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let import_identity = d.digest()?;
        let import_root = d.digest()?;
        let manifest_digest = d.digest()?;
        let source_anchor = LedgerAnchor::decode_canonical(&mut d)?;
        let segment_index = d.u64()?;
        let source_offset = d.u64()?;
        let capsule_digest = d.digest()?;
        let capsule = SensorCapsule::decode_canonical(&mut d)?;
        let width = d.u32()?;
        let height = d.u32()?;
        let encoded_sha256 = decode_sha(&mut d)?;
        let luma_sha256 = decode_sha(&mut d)?;
        let decoder = decode_sha(&mut d)?;
        let interpretation = match d.u8()? {
            0 => ComponentInterpretation::Grayscale,
            1 => ComponentInterpretation::YCbCr,
            _ => return Err(RecordedDecodeError::InvalidReceipt),
        };
        let mut integer = || -> Result<usize, RecordedDecodeError> {
            usize::try_from(d.u64()?).map_err(|_| RecordedDecodeError::Limit)
        };
        let codec = DecodeReceipt {
            encoded_sha256,
            luma_sha256,
            decoder,
            interpretation,
            mcus: integer()?,
            entropy_blocks: integer()?,
            restarts: integer()?,
            metadata_segments: integer()?,
            metadata_bytes: integer()?,
        };
        let work_units = d.u64()?;
        let mask_policy = decode_marker(&mut d)?;
        d.ensure_finished()?;
        let receipt = Self {
            import_identity,
            import_root,
            manifest_digest,
            source_anchor,
            segment_index,
            source_offset,
            capsule_digest,
            capsule,
            width,
            height,
            codec,
            work_units,
            mask_policy,
        };
        if receipt.encoded()? != bytes {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        Ok(receipt)
    }
    fn validate(&self) -> Result<(), RecordedDecodeError> {
        let pixels = u64::from(self.width) * u64::from(self.height);
        if self.width == 0
            || self.height == 0
            || self.width > 4096
            || self.height > 4096
            || pixels > 4_194_304
            || self.capsule.source_bytes == 0
            || self.capsule.source_bytes > 16 * 1024 * 1024
            || self.codec.mcus == 0
            || self.codec.entropy_blocks < self.codec.mcus
            || self.codec.restarts >= self.codec.mcus
            || self.codec.metadata_segments > 4096
            || self.codec.metadata_bytes as u64 > self.capsule.source_bytes
        {
            return Err(RecordedDecodeError::Limit);
        }
        if ![decoder_identity(), progressive_decoder_identity()].contains(&self.codec.decoder)
            || self.capsule.source_digest != sha(self.codec.encoded_sha256)
            || ContentDigest::sha256(&self.capsule.try_canonical_bytes()?) != self.capsule_digest
            || self.capsule.capture.earliest > self.capsule.capture.latest
            || self.capsule.receive_time < self.capsule.capture.earliest
            || [
                self.import_identity,
                self.import_root,
                self.manifest_digest,
                self.capsule_digest,
            ]
            .iter()
            .any(|digest| digest.algorithm() != DigestAlgorithm::Sha256)
        {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        Ok(())
    }
    fn manifest(&self) -> Result<ObjectManifest, RecordedDecodeError> {
        let metadata = self.digest()?;
        let mut children = BTreeSet::from([
            self.import_root,
            self.manifest_digest,
            self.capsule_digest,
            sha(self.codec.encoded_sha256),
            sha(self.codec.luma_sha256),
        ]);
        children.remove(&metadata);
        Ok(ObjectManifest::new(
            slot(self.identity())?.as_str(),
            children,
            Some(metadata),
        )?)
    }
    fn delta(&self, root: ContentDigest) -> Result<EvidenceDelta, RecordedDecodeError> {
        let name = hex(self.identity());
        Ok(EvidenceDelta {
            delta_id: format!("delta:recorded-decode:{name}"),
            family: "decode_receipt".to_owned(),
            object_id: ObjectId::parse(format!("object:recorded-decode:{name}"))?,
            prior_generation: None,
            new_generation: 1,
            validity: self.capsule.capture,
            plane: Plane::Cognition,
            payload_digest: self.digest()?,
            witness_digest: Some(root),
            operation_id: None,
        })
    }
}

/// Verify an exact completed frame's metadata and original import/capsule binding, without
/// reading encoded media or pixels. Historical mask bindings remain metadata; this function
/// grants no current pixel access and does not establish source-payload availability.
pub(crate) fn retained_frame_metadata(
    deployment: &dyn RetainedSource,
    receipt_digest: ContentDigest,
    expected_root: ContentDigest,
    expected_anchor: &LedgerAnchor,
    cx: &ReplayCx,
) -> Result<RecordedDecodeReceipt, RecordedDecodeError> {
    checkpoint(cx, "recorded_decode:metadata")?;
    let bytes =
        deployment.read_object_bounded(receipt_digest, MAX_RECORDED_DECODE_RECEIPT_BYTES)?;
    let receipt = RecordedDecodeReceipt::decode(&bytes, receipt_digest)?;
    // This native open verifies only import manifests/authority. It refuses committed import
    // deletion even when shared metadata or not-yet-unlinked source objects remain present.
    let retained = RetainedFileImport::open(
        deployment,
        receipt.import_identity,
        RetainedReadLimits::default(),
        cx,
    )?;
    let index = usize::try_from(receipt.segment_index).map_err(|_| RecordedDecodeError::Limit)?;
    let (capsule, capsule_digest) = source_capsule(deployment, &retained, index)?;
    if !matches!(retained.manifest().format.as_str(), "mjpeg" | "avimjpeg")
        || receipt.import_root != retained.import_root()
        || receipt.manifest_digest != retained.manifest_digest()
        || receipt.source_anchor != *retained.authority_anchor()
        || receipt.capsule != capsule
        || receipt.capsule_digest != capsule_digest
        || receipt.source_offset != retained.manifest().segment_spans[index].offset
    {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    let manifest = receipt.manifest()?;
    let target = batch_id(receipt.identity())?;
    let batch = deployment
        .ledger()
        .batches()
        .iter()
        .find(|batch| batch.batch_id == target)
        .ok_or(RecordedDecodeError::Unavailable)?;
    let mut children = manifest.children().to_vec();
    children.push(manifest.root());
    children.sort_unstable();
    children.dedup();
    if manifest.root() != expected_root
        || batch.new_anchor != *expected_anchor
        || batch.deltas.as_slice() != [receipt.delta(manifest.root())?]
        || batch.children != children
        || deployment.read_object_bounded(manifest.root(), manifest.canonical_bytes().len())?
            != manifest.canonical_bytes()
    {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    deployment.check_publication(
        &slot(receipt.identity())?,
        manifest.root(),
        manifest.children().len(),
    )?;
    for digest in manifest.children() {
        deployment.check_object_available(*digest)?;
    }
    checkpoint(cx, "recorded_decode:metadata_complete")?;
    Ok(receipt)
}

fn decode_sha(d: &mut CanonicalDecoder<'_>) -> Result<[u8; 32], RecordedDecodeError> {
    let value = d.digest()?;
    if value.algorithm() != DigestAlgorithm::Sha256 {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    Ok(value.bytes())
}

impl CanonicalEncode for RecordedDecodeReceipt {
    fn encode_canonical(&self, e: &mut CanonicalEncoder) {
        e.bytes(b"FSSYREC2");
        e.u32(2);
        e.text(RECORDED_DECODE_DOMAIN);
        e.digest(self.import_identity);
        e.digest(self.import_root);
        e.digest(self.manifest_digest);
        self.source_anchor.encode_canonical(e);
        e.u64(self.segment_index);
        e.u64(self.source_offset);
        e.digest(self.capsule_digest);
        self.capsule.encode_canonical(e);
        e.u32(self.width);
        e.u32(self.height);
        e.digest(sha(self.codec.encoded_sha256));
        e.digest(sha(self.codec.luma_sha256));
        e.digest(sha(self.codec.decoder));
        e.u8(interpretation_tag(self.codec.interpretation));
        for value in [
            self.codec.mcus,
            self.codec.entropy_blocks,
            self.codec.restarts,
            self.codec.metadata_segments,
            self.codec.metadata_bytes,
        ] {
            e.u64(value as u64);
        }
        e.u64(self.work_units);
        encode_marker(e, self.mask_policy);
    }
}

pub(crate) fn source_capsule(
    deployment: &dyn RetainedSource,
    retained: &RetainedFileImport,
    index: usize,
) -> Result<(SensorCapsule, ContentDigest), RecordedDecodeError> {
    let span = retained
        .manifest()
        .segment_spans
        .get(index)
        .ok_or(RecordedDecodeError::Unavailable)?;
    // The capsule's delta lives in one of the import's capsule batches c0..c<K-1>
    // (fss-2h5zq.23 deterministic partition); a small import has only c0.
    let capsule_batch_prefix = format!("batch:file-import:{}:c", hex(retained.import_identity()));
    let capsule_batches: Vec<_> = deployment
        .ledger()
        .batches()
        .iter()
        .filter(|b| {
            b.batch_id
                .as_str()
                .strip_prefix(capsule_batch_prefix.as_str())
                .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    if capsule_batches.is_empty() {
        return Err(RecordedDecodeError::Unavailable);
    }
    let object = format!("object:capsule:{}", span.capsule_id.as_str());
    let (batch, delta) = capsule_batches
        .iter()
        .find_map(|batch| {
            batch
                .deltas
                .iter()
                .find(|d| {
                    d.object_id.as_str() == object
                        && d.family == "sensor_capsule"
                        && d.plane == Plane::Authority
                        && d.prior_generation.is_none()
                        && d.new_generation == 1
                })
                .map(|delta| (*batch, delta))
        })
        .ok_or(RecordedDecodeError::InvalidReceipt)?;
    if !batch.children.contains(&delta.payload_digest)
        || super::retained::current_file_capsule(deployment, span)? != delta.payload_digest
    {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    deployment
        .check_file_media_members(&mut [delta.payload_digest, span.segment_sha256].into_iter())?;
    let bytes =
        deployment.read_object_bounded(delta.payload_digest, MAX_RECORDED_DECODE_RECEIPT_BYTES)?;
    if bytes.len() > MAX_RECORDED_DECODE_RECEIPT_BYTES
        || ContentDigest::sha256(&bytes) != delta.payload_digest
    {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    let capsule = SensorCapsule::from_canonical_bytes(&bytes)?;
    if capsule.capsule_id != span.capsule_id
        || capsule.capture != delta.validity
        || capsule.gap_before != span.gap_before
    {
        return Err(RecordedDecodeError::InvalidReceipt);
    }
    // The span metadata names the bytes; the capsule names their custody digest. A disagreement
    // is a custody mismatch, refused before anything is read or decoded.
    if capsule.source_digest != span.segment_sha256 || capsule.source_bytes != span.len {
        return Err(RecordedDecodeError::CustodyMismatch);
    }
    Ok((capsule, delta.payload_digest))
}

/// Source custody gate run before every codec call: `bytes` (the reassembled span) must have
/// exactly the capsule's byte count and SHA-256 source digest. A mismatch is the typed
/// [`RecordedDecodeError::CustodyMismatch`]; the caller decodes nothing (fss-2h5zq.41).
pub fn verify_custody(capsule: &SensorCapsule, bytes: &[u8]) -> Result<(), RecordedDecodeError> {
    if capsule.source_digest.algorithm() != DigestAlgorithm::Sha256
        || bytes.len() as u64 != capsule.source_bytes
        || ContentDigest::sha256(bytes) != capsule.source_digest
    {
        return Err(RecordedDecodeError::CustodyMismatch);
    }
    Ok(())
}

/// Retained source capsule of `segment` of a completed import, verified against its custody
/// (the sensor identity every privacy-mask lookup starts from).
pub fn retained_source_capsule(
    deployment: &dyn RetainedSource,
    retained: &RetainedFileImport,
    segment: usize,
) -> Result<SensorCapsule, RecordedDecodeError> {
    source_capsule(deployment, retained, segment).map(|(capsule, _)| capsule)
}

fn source(
    deployment: &dyn RetainedSource,
    request: &RecordedDecodeRequest,
    cx: &ReplayCx,
) -> Result<(RetainedFileImport, SensorCapsule, ContentDigest, Vec<u8>), RecordedDecodeError> {
    source_with_budget(deployment, request, cx, None)
}

fn source_with_budget(
    deployment: &dyn RetainedSource,
    request: &RecordedDecodeRequest,
    cx: &ReplayCx,
    source_budget: Option<&SourceReadBudget>,
) -> Result<(RetainedFileImport, SensorCapsule, ContentDigest, Vec<u8>), RecordedDecodeError> {
    if let Some(budget) = source_budget {
        budget.checkpoint()?;
    }
    checkpoint(cx, "recorded_decode:source")?;
    validate_limits(request.decode_limits)?;
    let retained =
        RetainedFileImport::open(deployment, request.import_identity, request.read_limits, cx)?;
    if !matches!(retained.manifest().format.as_str(), "mjpeg" | "avimjpeg") {
        return Err(RecordedDecodeError::UnsupportedMedia);
    }
    let span = retained
        .manifest()
        .segment_spans
        .get(request.segment_index)
        .ok_or(RecordedDecodeError::Unavailable)?;
    if span.len > request.decode_limits.maximum_bytes as u64 {
        return Err(RecordedDecodeError::Limit);
    }
    let (capsule, digest) = source_capsule(deployment, &retained, request.segment_index)?;
    let mut chunks = super::VerifiedChunkCache::with_source_budget(source_budget);
    let bytes = retained.read_segment_cached(
        deployment,
        request.segment_index,
        request.read_limits,
        cx,
        &mut chunks,
    )?;
    // Defence in depth, not a reachable branch of this composition (fss-2h5zq.42 D5): the gate
    // is implied by two earlier checks on the same span. `source_capsule` refused a capsule whose
    // `source_digest`/`source_bytes` differ from the span's `segment_sha256`/`len`
    // (CustodyMismatch, before any read), and `read_segment` refused reassembled bytes whose
    // length or SHA-256 differ from that span (`Source`). Bytes returned here therefore always
    // satisfy the capsule unless SHA-256 collides, so removing this call is an equivalent
    // mutant; no ledger, manifest or spool state (forged or not) reaches it. It stays as the
    // single statement of the custody invariant immediately before every codec call, so that a
    // future change to either earlier check cannot open a path to decoding unverified bytes.
    // The gate itself is proven directly by
    // `decode_receipt_contract::custody_gate_refuses_bytes_that_disagree_with_the_capsule`.
    verify_custody(&capsule, &bytes)?;
    if let Some(budget) = source_budget {
        budget.checkpoint()?;
    }
    Ok((retained, capsule, digest, bytes))
}

/// Fully decoded pixels and provenance from a completed root-last publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecordedFrame {
    receipt: RecordedDecodeReceipt,
    pixels: Vec<u8>,
    publication_root: ContentDigest,
    authority_anchor: LedgerAnchor,
}

impl RecordedFrame {
    /// Decode exact retained source using the canonical codec, retain pixels and receipt, then
    /// publish the graph root and append the final typed decode delta. No inference/effect runs.
    ///
    /// Repeated successful requests are authority-idempotent. A cut after root publication but
    /// before the final delta leaves an explicit incomplete decode; repeating this call resumes
    /// it. `open` never calls an incomplete decode complete. Staged objects may remain on error.
    /// Parent cancellation is checked at composition boundaries; supply a cancellable codec
    /// budget for cancellation within a frame. A shared budget accumulates across frame calls.
    /// Completed results requested at the codec's ceiling limits are revalidated without codec
    /// work; under narrower limits the codec re-runs only to decide admission, so the outcome
    /// equals a fresh root's whatever was decoded before. Damaged completed custody fails
    /// closed; recovery never regenerates it as an undocumented repair operation.
    pub fn decode_and_publish(
        deployment: &mut ReferenceDeployment,
        request: &RecordedDecodeRequest,
        budget: &mut DecodeBudget<'_>,
        cx: &ReplayCx,
    ) -> Result<Self, RecordedDecodeError> {
        Self::decode_and_publish_with_source_budget(deployment, request, budget, cx, None)
    }

    /// The native owner path with a caller-owned, nonrenewable original-source allowance.
    pub(crate) fn decode_and_publish_with_source_budget(
        deployment: &mut ReferenceDeployment,
        request: &RecordedDecodeRequest,
        budget: &mut DecodeBudget<'_>,
        cx: &ReplayCx,
        source_budget: Option<&SourceReadBudget>,
    ) -> Result<Self, RecordedDecodeError> {
        let (retained, capsule, capsule_digest, encoded) =
            source_with_budget(deployment, request, cx, source_budget)?;
        let mask = current_mask(deployment, &capsule.sensor_id)?;
        let identity = key(
            retained.import_root(),
            request.segment_index as u64,
            decoder_identity_for_frame(&encoded),
            request.interpretation,
            mask.digest(),
        );
        let completion = batch_id(identity)?;
        if deployment
            .ledger()
            .batches()
            .iter()
            .any(|batch| batch.batch_id == completion)
        {
            // A completed decode with missing/corrupt custody is not an unattempted decode.
            // Propagate the precise recovery refusal without staging replacement bytes. Only
            // absence of its final batch permits execution/resume.
            //
            // History independence (fss-2h5zq.42 D4): the success identity excludes the decode
            // limits (they do not change admitted pixels), so a decode completed under wider
            // limits must not decide a narrower request. A fresh root runs the codec under the
            // request's limits; so does this path, unless the limits are the codec's hard
            // ceilings, which admit every decodable frame (the codec's bounds are monotone).
            // A `Limit` refusal then surfaces as `Codec(Limit)` exactly as in a fresh root and
            // retains nothing here; an admitted frame reopens the completed decode.
            if !at_codec_ceilings(request.decode_limits) {
                decode_luma(
                    &encoded,
                    capsule.source_digest.bytes(),
                    request.interpretation,
                    request.decode_limits,
                    budget,
                )?;
            }
            return Self::open_with_source_budget(deployment, request, cx, source_budget);
        }
        let used_before = budget.used();
        let image = decode_luma(
            &encoded,
            capsule.source_digest.bytes(),
            request.interpretation,
            request.decode_limits,
            budget,
        )?;
        checkpoint(cx, STAGE_RECORDED_DECODE)?;
        let [width, height] = image.dimensions();
        // The mask is applied before the pixels are staged, digested or returned: no unmasked
        // luma leaves this function, and the receipt carries only the masked plane's digest.
        let (pixels, codec) = masked_luma(&mask, image.pixels(), image.receipt(), [width, height])?;
        drop(image);
        let receipt = RecordedDecodeReceipt {
            import_identity: retained.import_identity(),
            import_root: retained.import_root(),
            manifest_digest: retained.manifest_digest(),
            source_anchor: retained.authority_anchor().clone(),
            segment_index: request.segment_index as u64,
            source_offset: retained.manifest().segment_spans[request.segment_index].offset,
            capsule_digest,
            capsule,
            width,
            height,
            codec,
            work_units: budget
                .used()
                .checked_sub(used_before)
                .ok_or(RecordedDecodeError::InvalidReceipt)?,
            mask_policy: mask.policy_digest(),
        };
        let receipt_bytes = receipt.encoded()?;
        let manifest = receipt.manifest()?;
        let slot = slot(receipt.identity())?;
        let visible_root = deployment.publisher().root(&slot).map(|root| root.root);
        if let Some(existing) = &visible_root
            && *existing != manifest.root()
        {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        for bytes in [
            encoded.as_slice(),
            pixels.as_slice(),
            receipt_bytes.as_slice(),
        ] {
            if let Some(budget) = source_budget {
                budget.checkpoint()?;
            }
            checkpoint(cx, "recorded_decode:stage")?;
            let digest = deployment.publisher_mut().stage_object(bytes)?;
            deployment.publisher_mut().verify_object(digest)?;
        }
        // `stage_manifest` refuses a visible slot by design; a resume after the root-to-receipt
        // interruption finds the identical root already published and only owes the ledger batch.
        if visible_root.is_none() {
            deployment
                .publisher_mut()
                .stage_manifest(&slot, &manifest)?;
        }
        deployment.publish_and_commit(&slot, &manifest, receipt.capsule.capture, cx)?;
        checkpoint(cx, STAGE_RECORDED_DECODE_COMMIT)?;
        let mut children = manifest.children().to_vec();
        children.push(manifest.root());
        let anchor = deployment.append_batch(
            batch_id(receipt.identity())?,
            vec![receipt.delta(manifest.root())?],
            children,
            cx,
        )?;
        // No fallible work after the final authority commit: cancellation cannot erase success.
        cx.checkpoint_post_commit("recorded_decode:complete");
        Ok(Self {
            receipt,
            pixels,
            publication_root: manifest.root(),
            authority_anchor: anchor,
        })
    }

    /// Reopen completed decoded pixels without the original input file or another codec run.
    /// Revalidates source custody, exact receipt/delta/manifest closure, and all pixel bytes.
    /// Checksums establish retained consistency; use `verify_by_replay` to reproduce the decode.
    /// Immutable owners account for every read without acquiring the deployment's writer lock.
    pub fn open(
        deployment: &dyn RetainedSource,
        request: &RecordedDecodeRequest,
        cx: &ReplayCx,
    ) -> Result<Self, RecordedDecodeError> {
        Self::open_with_source_budget(deployment, request, cx, None)
    }

    pub(crate) fn open_with_source_budget(
        deployment: &dyn RetainedSource,
        request: &RecordedDecodeRequest,
        cx: &ReplayCx,
        source_budget: Option<&SourceReadBudget>,
    ) -> Result<Self, RecordedDecodeError> {
        let (retained, capsule, capsule_digest, encoded) =
            source_with_budget(deployment, request, cx, source_budget)?;
        let decoder = decoder_identity_for_frame(&encoded);
        let mask = current_mask(deployment, &capsule.sensor_id)?;
        let lineage = |binding: ContentDigest| {
            batch_id(key(
                retained.import_root(),
                request.segment_index as u64,
                decoder,
                request.interpretation,
                binding,
            ))
        };
        let target = lineage(mask.digest())?;
        let identity = key(
            retained.import_root(),
            request.segment_index as u64,
            decoder,
            request.interpretation,
            mask.digest(),
        );
        let batches = deployment.ledger().batches();
        let Some(batch) = batches.iter().find(|b| b.batch_id == target) else {
            // A decode retained under no or a superseded mask policy exists but is never served:
            // its pixels are not masked by the sensor's current policy.
            for superseded in superseded_bindings(deployment, &capsule.sensor_id)? {
                let other = lineage(superseded)?;
                if batches.iter().any(|b| b.batch_id == other) {
                    return Err(PrivacyMaskError::UnmaskedAccessRefused.into());
                }
            }
            return Err(RecordedDecodeError::Unavailable);
        };
        if batch.deltas.len() != 1 {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let delta = &batch.deltas[0];
        let bytes = deployment
            .read_object_bounded(delta.payload_digest, MAX_RECORDED_DECODE_RECEIPT_BYTES)?;
        let receipt = RecordedDecodeReceipt::decode(&bytes, delta.payload_digest)?;
        if receipt.identity() != identity
            || receipt.import_identity != retained.import_identity()
            || receipt.import_root != retained.import_root()
            || receipt.manifest_digest != retained.manifest_digest()
            || receipt.source_anchor != *retained.authority_anchor()
            || receipt.capsule != capsule
            || receipt.capsule_digest != capsule_digest
            || receipt.codec.interpretation != request.interpretation
            || receipt.mask_policy != mask.policy_digest()
            || receipt.source_offset
                != retained.manifest().segment_spans[request.segment_index].offset
        {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let maximum = request.decode_limits;
        if receipt.width > maximum.maximum_dimension
            || receipt.height > maximum.maximum_dimension
            || u64::from(receipt.width) * u64::from(receipt.height) > maximum.maximum_pixels as u64
            || receipt.codec.metadata_segments > maximum.maximum_markers
        {
            return Err(RecordedDecodeError::Limit);
        }
        let manifest = receipt.manifest()?;
        if *delta != receipt.delta(manifest.root())? {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let mut children = manifest.children().to_vec();
        children.push(manifest.root());
        children.sort_unstable();
        children.dedup();
        if batch.children != children {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let slot = slot(identity)?;
        deployment.check_publication(&slot, manifest.root(), manifest.children().len())?;
        if deployment.read_object_bounded(manifest.root(), manifest.canonical_bytes().len())?
            != manifest.canonical_bytes()
        {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let pixel_count = usize::try_from(u64::from(receipt.width) * u64::from(receipt.height))
            .map_err(|_| RecordedDecodeError::Limit)?;
        let pixels = deployment.read_object_bounded(sha(receipt.codec.luma_sha256), pixel_count)?;
        if pixels.len() as u64 != u64::from(receipt.width) * u64::from(receipt.height)
            || ContentDigest::sha256(&pixels) != sha(receipt.codec.luma_sha256)
        {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        checkpoint(cx, "recorded_decode:read_complete")?;
        if let Some(budget) = source_budget {
            budget.checkpoint()?;
        }
        deployment.verify_read_head()?;
        Ok(Self {
            receipt,
            pixels,
            publication_root: manifest.root(),
            authority_anchor: batch.new_anchor.clone(),
        })
    }
    /// Reproduce the complete canonical decoder output; never changes authority or storage.
    pub fn verify_by_replay(
        &self,
        deployment: &dyn RetainedSource,
        request: &RecordedDecodeRequest,
        budget: &mut DecodeBudget<'_>,
        cx: &ReplayCx,
    ) -> Result<(), RecordedDecodeError> {
        let reopened = Self::open(deployment, request, cx)?;
        if reopened != *self {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        let (_, capsule, _, bytes) = source(deployment, request, cx)?;
        let mask = current_mask(deployment, &capsule.sensor_id)?;
        let before = budget.used();
        let image = decode_luma_for_identity(
            self.receipt.codec.decoder,
            &bytes,
            capsule.source_digest.bytes(),
            request.interpretation,
            request.decode_limits,
            budget,
        )?;
        let (pixels, codec) =
            masked_luma(&mask, image.pixels(), image.receipt(), image.dimensions())?;
        if image.dimensions() != self.receipt.dimensions()
            || mask.policy_digest() != self.receipt.mask_policy
            || codec != self.receipt.codec
            || pixels != self.pixels
            || budget.used() - before != self.receipt.work_units
        {
            return Err(RecordedDecodeError::InvalidReceipt);
        }
        checkpoint(cx, "recorded_decode:replay_complete")?;
        deployment.verify_read_head()?;
        Ok(())
    }
    /// Complete source and codec provenance.
    #[must_use]
    pub fn receipt(&self) -> &RecordedDecodeReceipt {
        &self.receipt
    }
    /// Tight row-major full-range Y, not RGB and not an oriented display rendering. Masked
    /// samples (when the receipt names a policy) hold the fixed mask fill.
    #[must_use]
    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }
    /// Durable immutable graph root, also witnessed by the final decode delta.
    #[must_use]
    pub fn publication_root(&self) -> ContentDigest {
        self.publication_root
    }
    /// Exact final decode-receipt anchor; retries do not substitute the latest global anchor.
    #[must_use]
    pub fn authority_anchor(&self) -> &LedgerAnchor {
        &self.authority_anchor
    }
    /// Portable binary PGM rendering. The export digest differs from the raw luma digest.
    #[must_use]
    pub fn pgm_bytes(&self) -> Vec<u8> {
        let mut bytes =
            format!("P5\n{} {}\n255\n", self.receipt.width, self.receipt.height).into_bytes();
        bytes.extend_from_slice(&self.pixels);
        bytes
    }
}

/// Applies `mask` to a decoded luma plane and returns it with the codec receipt whose
/// `luma_sha256` names the published (masked) plane.
fn masked_luma(
    mask: &MaskBinding,
    luma: &[u8],
    codec: DecodeReceipt,
    dimensions: [u32; 2],
) -> Result<(Vec<u8>, DecodeReceipt), RecordedDecodeError> {
    let mut pixels = luma.to_vec();
    mask.apply_luma(&mut pixels, dimensions)?;
    let codec = DecodeReceipt {
        luma_sha256: ContentDigest::sha256(&pixels).bytes(),
        ..codec
    };
    Ok((pixels, codec))
}

/// Retained H.264 Annex-B range decoding bound to the same source custody.
/// The parameter-set spans of an MP4 import whose reason starts with `prefix`, in file order,
/// and their common sample NAL length-field size. Without exactly one consistent size the import
/// is a custody inconsistency.
fn mp4_parameter_sets(
    retained: &RetainedFileImport,
    prefix: &str,
) -> Result<(Vec<usize>, usize), RecordedDecodeError> {
    let mut indexes = Vec::new();
    let mut length = None;
    for (index, span) in retained.manifest().omission_spans.iter().enumerate() {
        let Some(size) = span.reason.strip_prefix(prefix) else {
            continue;
        };
        let size = match size {
            "1" => 1,
            "2" => 2,
            "4" => 4,
            _ => return Err(RecordedDecodeError::CustodyMismatch),
        };
        if length.is_some_and(|known| known != size) {
            return Err(RecordedDecodeError::CustodyMismatch);
        }
        length = Some(size);
        indexes.push(index);
    }
    let length = length.ok_or(RecordedDecodeError::CustodyMismatch)?;
    indexes.sort_by_key(|index| retained.manifest().omission_spans[*index].offset);
    Ok((indexes, length))
}

/// An added in-band import retains one whole original sample entry instead of the historical
/// parameter-only omission spans. The explicit marker prevents reinterpreting older imports.
fn mp4_inband_entry(
    retained: &RetainedFileImport,
    expected: &str,
    legacy: bool,
) -> Result<Option<(usize, usize)>, RecordedDecodeError> {
    use super::{MP4_AVC_INBAND_ENTRY_REASON_PREFIX, MP4_HEVC_INBAND_ENTRY_REASON_PREFIX};
    let mut present = false;
    for span in &retained.manifest().omission_spans {
        if [
            MP4_AVC_INBAND_ENTRY_REASON_PREFIX,
            MP4_HEVC_INBAND_ENTRY_REASON_PREFIX,
        ]
        .iter()
        .any(|prefix| span.reason.starts_with(prefix))
        {
            if !span.reason.starts_with(expected) {
                return Err(RecordedDecodeError::CustodyMismatch);
            }
            present = true;
        }
    }
    if !present {
        return Ok(None);
    }
    if legacy {
        return Err(RecordedDecodeError::UnsupportedMedia);
    }
    let (entries, length) = mp4_parameter_sets(retained, expected)?;
    if entries.len() != 1
        || retained.manifest().omission_spans.iter().any(|span| {
            [
                super::MP4_PARAMETER_SET_REASON_PREFIX,
                super::MP4_HEVC_PARAMETER_SET_REASON_PREFIX,
            ]
            .iter()
            .any(|prefix| span.reason.starts_with(prefix))
        })
    {
        return Err(RecordedDecodeError::CustodyMismatch);
    }
    Ok(Some((entries[0], length)))
}

struct InbandBootstrapRead<'a> {
    retained: &'a RetainedFileImport,
    sample: &'a [u8],
    first_sample: usize,
    limits: RetainedReadLimits,
    source_budget: Option<&'a super::retained::SourceReadBudget>,
}

/// Cold bootstrap reads only the retained original sample entry and selected sample. The
/// container helper validates the actual referenced tuple and random-access self-containment;
/// earlier samples can neither substitute a missing definition nor charge unbounded reads.
fn inband_parameter_sets(
    deployment: &dyn RetainedSource,
    source: InbandBootstrapRead<'_>,
    entry: (usize, usize),
    codec: fss_container::demux::VideoCodec,
    budget: Option<&mut video_budget::RecordedVideoDecodeBudget>,
    cx: &ReplayCx,
) -> Result<
    (
        fss_container::demux::InbandConfiguration,
        fss_container::demux::InbandSampleParameters,
    ),
    RecordedDecodeError,
> {
    use fss_container::demux::{DemuxError, DemuxLimits, InbandSampleEntry, MAX_MP4_INPUT_BYTES};
    let bytes = source.retained.read_omission_span_budgeted(
        deployment,
        entry.0,
        source.limits,
        cx,
        source.source_budget,
    )?;
    if let Some(budget) = budget {
        // The new profile parses both byte sets at open, before feeding the bounded tuple to
        // the codec. Existing static imports retain their previous reservation behavior.
        budget.reserve(
            bytes
                .len()
                .checked_add(source.sample.len())
                .ok_or(RecordedDecodeError::Limit)?,
            0,
            cx,
        )?;
    }
    let mut check = || {
        cx.checkpoint("recorded_video:inband_bootstrap")
            .map_err(|_| DemuxError::Cancelled)
    };
    let error = |error| match error {
        DemuxError::Cancelled => RecordedDecodeError::Cancelled,
        DemuxError::Limit => RecordedDecodeError::Limit,
        _ => RecordedDecodeError::CustodyMismatch,
    };
    let configuration_limits = DemuxLimits {
        maximum_input_bytes: usize::try_from(
            source
                .limits
                .max_source_bytes
                .min(MAX_MP4_INPUT_BYTES as u64),
        )
        .map_err(|_| RecordedDecodeError::Limit)?,
        ..DemuxLimits::default()
    };
    let parsed = InbandSampleEntry::parse_with_checkpoint(&bytes, configuration_limits, &mut check)
        .map_err(error)?;
    if parsed.codec() != codec || parsed.nal_length_bytes() != entry.1 {
        return Err(RecordedDecodeError::CustodyMismatch);
    }
    let mut state = parsed
        .stream_with_checkpoint(source.first_sample, &mut check)
        .map_err(error)?;
    let parameters = state
        .sample_with_checkpoint(source.sample, &mut check)
        .map_err(error)?;
    Ok((state, parameters))
}

fn next_inband_parameters(
    state: &mut fss_container::demux::InbandConfiguration,
    sample: &[u8],
    mut budget: Option<&mut video_budget::RecordedVideoDecodeBudget>,
    cx: &ReplayCx,
) -> Result<fss_container::demux::InbandSampleParameters, RecordedDecodeError> {
    use fss_container::demux::DemuxError;
    let parameters = state
        .sample_with_checkpoint(sample, &mut || {
            cx.checkpoint("recorded_video:inband_sample")
                .map_err(|_| DemuxError::Cancelled)
        })
        .map_err(|error| match error {
            DemuxError::Cancelled => RecordedDecodeError::Cancelled,
            DemuxError::Limit => RecordedDecodeError::Limit,
            _ => RecordedDecodeError::CustodyMismatch,
        })?;
    for nal in parameters.decoder_prefix() {
        if let Some(budget) = budget.as_deref_mut() {
            budget.reserve(nal.len(), 0, cx)?;
        }
    }
    Ok(parameters)
}

pub mod h264;
/// Retained H.265/HEVC Annex-B range decoding bound to the same source custody.
pub mod h265;
/// Retained receipts of source-determined decode refusals, and the per-capsule outcome
/// composition (fss-2h5zq.41).
pub mod refusal;
pub(crate) mod video_access_unit;
/// Conservative cumulative admission accounting for retained H.264/H.265 range decoding.
pub mod video_budget;
/// Declared BT.601 limited-range conversion of retained H.264/H.265 4:2:0 pictures to RGB.
pub mod video_rgb;
/// Conservative source-time selection of decoded output with explicit clock and provenance pins.
pub mod window;

#[cfg(test)]
mod tests;
