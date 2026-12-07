#![forbid(unsafe_code)]
//! Distinct native source domains reuse the existing complete geometry encoder.

use super::*;

#[allow(clippy::result_large_err)]
pub(super) fn exposure(
    sensor: &SensorId,
    stream: &StreamId,
    generation: u64,
    sequence: u64,
    received: i128,
    encoded_source: ContentDigest,
) -> Result<ContentDigest> {
    let mut e = CanonicalEncoder::new();
    e.text(EXPOSURE_DOMAIN);
    sensor.encode_canonical(&mut e);
    stream.encode_canonical(&mut e);
    e.u64(generation);
    e.u64(sequence);
    e.i128(received);
    e.digest(encoded_source);
    Ok(ContentDigest::sha256(
        &e.finish_checked().map_err(RecordedDecodeError::from)?,
    ))
}

#[allow(clippy::result_large_err)]
pub(super) fn luma(
    source: &NativeLumaProvenance,
    interpretation: &str,
    limits: NativeLumaDecodeLimits,
    work: u64,
) -> Result<Vec<u8>> {
    let mut e = CanonicalEncoder::new();
    e.text(LUMA_RECEIPT_DOMAIN);
    source.encode_lineage(&mut e);
    e.text(interpretation);
    e.u32(limits.max_dimension);
    e.u64(limits.max_pixels);
    e.u64(limits.max_work_units);
    e.u64(work);
    let bytes = e.finish_checked().map_err(RecordedDecodeError::from)?;
    if bytes.len() > 32 * 1024 {
        return Err(RecordedLocalizationError::InvalidRequest);
    }
    Ok(bytes)
}

#[allow(clippy::result_large_err, clippy::too_many_arguments)]
pub(super) fn localization(
    source: &NativeLumaProvenance,
    anchor: &LedgerAnchor,
    native_receipt: &[u8],
    plan: RecordedLocalizationPlan<'_>,
    result: &ImageLocalization,
    rectification: Option<&RectificationReceipt>,
    work: u64,
    decode_work: u64,
) -> Result<Vec<u8>> {
    let mut e = CanonicalEncoder::new();
    e.text(RECEIPT_DOMAIN);
    e.text("unactivated_camera_pose_candidates");
    source.encode_lineage(&mut e);
    e.digest(source.decode_receipt);
    anchor.encode_canonical(&mut e);
    e.bytes(native_receipt);
    crate::ingest::twin_localization::receipt::computation(&mut e, plan, result, rectification)?;
    e.u64(work);
    e.u64(decode_work);
    let bytes = e.finish_checked().map_err(RecordedDecodeError::from)?;
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(RecordedLocalizationError::InvalidRequest);
    }
    Ok(bytes)
}
