#![forbid(unsafe_code)]
//! Verify the current and historical JPEG receipt preimages before any derivative is used.
use super::*;
use crate::contract_basis::media_hydration::decode_base64;
use std::collections::BTreeSet;

type Proof<'a> = BTreeSet<&'a str>;

pub(super) fn validate(body: &Object, proof: &[&str], id: &MediaIdentity<'_>) -> Option<()> {
    let frames = array(body, "frames")?;
    let limits = object(body, "limits")?;
    let keys = proof.iter().copied().collect::<Proof<'_>>();
    check(
        frames.len() as u64 <= amount(limits, "maxH3Frames")?
            && keys.len() == proof.len()
            && text(body, "receiptDigest")? == id.fingerprint,
    )?;
    let mut agg = CanonicalEncoder::new();
    agg.text(MediaRoute::VisualH3.receipt_domain());
    id.anchor.encode_canonical(&mut agg);
    let target = text(body, "target")?;
    agg.text(target);
    agg.u64(frames.len() as u64);
    let mut total = 0u64;
    for frame in frames {
        let f = frame.object()?;
        let r = object(f, "receipt")?;
        let size = amount(r, "outputBytes")?;
        total = total.checked_add(size)?;
        check(
            total <= amount(limits, "maxH3Bytes")?
                && amount(f, "segmentIndex")? == amount(r, "segmentIndex")?
                && keys.contains(text(r, "receiptDigest")?)
                && keys.contains(text(r, "outputJpegSha256")?),
        )?;
        if let Some(import) = target.strip_prefix("import:") {
            check(import == text(r, "sourceImportId")?)?;
        } else {
            check(target.starts_with("event:"))?;
        }
        let jpeg = decode_base64(text(f, "jpegBase64")?).ok()?;
        check(
            jpeg.len() as u64 == size
                && jpeg.starts_with(&[255, 216])
                && jpeg.ends_with(&[255, 217])
                && ContentDigest::sha256(&jpeg) == digest(r, "outputJpegSha256")?,
        )?;
        frame_seal(r, id.anchor, &keys, amount(limits, "maxDimension")?)?;
        agg.digest(digest(r, "receiptDigest")?);
    }
    check(
        total == amount(body, "totalOutputBytes")?
            && ContentDigest::sha256(&agg.finish_checked().ok()?).to_text() == id.fingerprint,
    )
}

fn frame_seal(r: &Object, anchor: &LedgerAnchor, keys: &Proof<'_>, limit: u64) -> Option<()> {
    let mut e = CanonicalEncoder::new();
    e.text(text(r, "schema")?);
    anchor.encode_canonical(&mut e);
    e.u64(amount(r, "segmentIndex")?);
    e.digest(digest(r, "sourceImportId")?);
    if let Some(native) = object(r, "nativeSource") {
        check(
            text(native, "sensorId")? == text(r, "sensorId")?
                && amount(native, "frameIndex")? == amount(r, "segmentIndex")?,
        )?;
        native_fields(&mut e, native, keys, text(r, "schema")?)?;
    } else {
        check(keys.contains(text(r, "sourceCapsuleDigest")?))?;
        e.digest(digest(r, "sourceCapsuleDigest")?);
    }
    e.text(text(r, "sensorId")?);
    let mask = text(r, "privacyMaskBinding")?;
    e.text(mask);
    e.digest(digest(r, "privacyMaskBindingDigest")?);
    let active = mask == "sensor_policy";
    e.bool(active);
    if active {
        e.digest(digest(r, "privacyMaskPolicyDigest")?);
        e.bool(true);
        e.u64(amount(r, "privacyMaskGeneration")?);
        check(text(r, "appliedRedactionTransform")? == "transform:bounding_box_redact")?;
    } else {
        check(
            r.get("privacyMaskPolicyDigest")? == &Value::Null
                && r.get("privacyMaskGeneration")? == &Value::Null
                && text(r, "appliedRedactionTransform")? == "none:no_policy_at_anchor",
        )?;
        e.bool(false);
    }
    e.text(text(r, "appliedRedactionTransform")?);
    e.text(text(r, "unmaskedAccess")?);
    let dims = array(r, "sourceDimensions")?;
    let width = u32::try_from(dims.first()?.integer()?).ok()?;
    let height = u32::try_from(dims.get(1)?.integer()?).ok()?;
    e.u32(width);
    e.u32(height);
    let crop = object(r, "cropBox");
    e.bool(crop.is_some());
    if let Some(c) = crop {
        check(
            amount(c, "x")?.checked_add(amount(c, "width")?)? <= u64::from(width)
                && amount(c, "y")?.checked_add(amount(c, "height")?)? <= u64::from(height),
        )?;
        for k in ["x", "y", "width", "height"] {
            e.u32(u32::try_from(amount(c, k)?).ok()?);
        }
    }
    for k in ["width", "height"] {
        let n = amount(r, k)?;
        check(n > 0 && n <= limit)?;
        e.u32(u32::try_from(n).ok()?);
    }
    e.u64(amount(r, "outputBytes")?);
    e.digest(digest(r, "outputJpegSha256")?);
    e.digest(digest(r, "encoderReceiptDigest")?);
    check(ContentDigest::sha256(&e.finish_checked().ok()?) == digest(r, "receiptDigest")?)
}

fn source(e: &mut CanonicalEncoder, n: &Object, keys: &Proof<'_>) -> Option<()> {
    e.text(text(n, "rootId")?);
    e.digest(digest(n, "rootRecordDigest")?);
    e.u64(amount(n, "rootGeneration")?);
    e.digest(digest(n, "mediaChunkDigest")?);
    e.digest(digest(n, "importMetadataDigest")?);
    e.u64(amount(n, "importCommitSequence")?);
    for field in [
        "rootRecordDigest",
        "mediaChunkDigest",
        "importMetadataDigest",
    ] {
        check(keys.contains(text(n, field)?))?;
    }
    Some(())
}

fn native_fields(
    e: &mut CanonicalEncoder,
    n: &Object,
    keys: &Proof<'_>,
    schema: &str,
) -> Option<()> {
    source(e, n, keys)?;
    e.text(text(n, "sensorId")?);
    e.text(text(n, "streamId")?);
    e.u64(amount(n, "streamGeneration")?);
    e.u64(amount(n, "frameIndex")?);
    e.u64(amount(n, "sequence")?);
    e.i128(n.get("hostReceiveNs")?.integer()?);
    check(keys.contains(text(n, "sourceDigest")?))?;
    e.digest(digest(n, "sourceDigest")?);
    e.u64(amount(n, "sourceBytes")?);
    e.u8(match text(n, "codec")? {
        "h264" => 1,
        "h265" => 2,
        "mjpeg" => 3,
        _ => return None,
    });
    e.u32(u32::try_from(amount(n, "flags")?).ok()?);
    e.digest(digest(n, "decoderIdentity")?);
    e.digest(digest(n, "maskedRgbSha256")?);
    let start = amount(n, "predictionStartFrameIndex");
    let chunks = array(n, "predictionChain");
    let expected = MediaRoute::native_receipt_domain(start.is_some(), chunks.is_some());
    check(schema == expected && start.is_some() == n.contains_key("predictionStartFrameIndex"))?;
    if let Some(first) = start {
        e.u64(first);
    }
    if let Some(chunks) = chunks {
        e.text("fss.native.prediction-chain.v1");
        e.u64(chunks.len() as u64);
        for chunk in chunks {
            let c = chunk.object()?;
            source(e, c, keys)?;
            for field in [
                "firstFrameIndex",
                "frameCount",
                "firstSequence",
                "lastSequence",
            ] {
                e.u64(amount(c, field)?);
            }
            check(amount(c, "frameCount")? == array(c, "sourceDigests")?.len() as u64)?;
            for field in ["sourceDigests", "eventHoldProofs"] {
                let proofs = array(c, field)?;
                e.u64(proofs.len() as u64);
                for value in proofs {
                    check(keys.contains(value.text()?))?;
                    e.digest(ContentDigest::parse(value.text()?).ok()?);
                }
            }
        }
    }
    Some(())
}
