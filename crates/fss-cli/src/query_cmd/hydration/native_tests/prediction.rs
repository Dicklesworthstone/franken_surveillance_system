#![forbid(unsafe_code)]

use super::*;

mod cross_chunk;

const AVC: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fss-codec-h264/tests/fixtures/decode/m_b_spatial.h264"
));
const HEVC: &[u8] = include_bytes!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fss-codec-h265/tests/fixtures/decode/b_128x96_weighted.h265"
));

// The reference streams each use a single slice per picture and in-band parameters.
fn samples(codec: MediaCodec, bytes: &[u8]) -> Vec<(Vec<u8>, bool)> {
    let mut frames = Vec::new();
    let mut sample = Vec::new();
    for nal in fss_codec_h264::annex_b_nal_units(bytes) {
        sample.extend_from_slice(&[0, 0, 0, 1]);
        sample.extend_from_slice(nal);
        let (vcl, key) = match codec {
            MediaCodec::H264 => (matches!(nal[0] & 31, 1 | 5), nal[0] & 31 == 5),
            _ => (
                (nal[0] >> 1) & 63 < 32,
                matches!((nal[0] >> 1) & 63, 16..=21),
            ),
        };
        if vcl {
            frames.push((std::mem::take(&mut sample), key));
        }
    }
    frames
}

#[test]
fn native_h3_refuses_to_reconstruct_a_frame_from_a_deleted_predictor() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        let frames = samples(codec, bytes);
        let dependency = ContentDigest::sha256(&frames[1].0);
        let target = ContentDigest::sha256(&frames[2].0);
        let input_bytes: u64 = frames[..3]
            .iter()
            .map(|(sample, _)| sample.len() as u64)
            .sum();
        let fixture = Fixture::from_frames(codec, frames[..3].to_vec())?;
        let answer = hydrate_h3(&fixture.request(vec![2])?, &|| false)?;
        let frame = answer.frames.first().ok_or("missing requested frame")?;
        let source = frame
            .receipt
            .native_source
            .as_ref()
            .ok_or("native source")?;
        assert_eq!(source.frame_index, 2);
        assert_eq!(source.prediction_start, Some(0));
        assert_eq!(source.source_digest, target);
        assert!(
            frame
                .receipt
                .to_json()
                .contains(super::super::NATIVE_PREDICTED_H3_RECEIPT_DOMAIN)
        );
        assert!(answer.budget.decode_work_units > input_bytes);
        let [width, height] = frame.receipt.source_dimensions;
        let policy = fixture.mask_rectangles([width, height], &[[0, 0, width, height]])?;
        let masked = hydrate_h3(&fixture.request(vec![2])?, &|| false)?;
        let receipt = &masked.frames[0].receipt;
        assert_eq!(receipt.privacy_mask_policy_digest, Some(policy));
        let fill = MASK_FILL_RGB.repeat(width as usize * height as usize);
        assert_eq!(
            receipt
                .native_source
                .as_ref()
                .ok_or("masked source")?
                .masked_rgb_sha256,
            ContentDigest::sha256(&fill)
        );
        let mut log = ObjectTombstoneLog::open(
            &fixture.root.join("objects/roots/object-tombstones.fssr"),
            DurabilityMode::Fsync,
        )?;
        let _ = log.append_batch(&[(dependency, ContentDigest::sha256(b"deleted reference"))])?;
        drop(log);
        assert!(hydrate_h3(&fixture.request(vec![2])?, &|| false).is_err());
        assert!(hydrate_h3(&fixture.request(vec![0])?, &|| false).is_ok());
    }
    Ok(())
}
