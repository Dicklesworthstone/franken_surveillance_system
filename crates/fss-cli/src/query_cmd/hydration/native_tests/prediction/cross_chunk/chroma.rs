#![forbid(unsafe_code)]

use super::*;

#[test]
fn native_h3_cross_chunk_masks_shared_chroma_identically_to_one_chunk_replay() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        let frames = samples(codec, bytes);
        let complete = Fixture::from_frames(codec, frames[..5].to_vec())?;
        let (split, _) = split_stream(codec, bytes)?;
        let decode = |fixture: &Fixture, index: usize| -> Test<_> {
            let request = fixture.request(vec![index])?;
            let cx = build_readonly_cx(
                &fixture.root,
                &request.principal,
                &request.capabilities.granted_capabilities,
            )?;
            let cancelled = || false;
            let owner = open_readonly_source(&fixture.root, &cx, &cancelled)?;
            let native = NativeRetainedImport::open(&owner, fixture.import.import_id)?
                .ok_or("missing source for chroma comparison")?;
            let frame = native.decode_frame(index, &cancelled)?;
            native.revalidate_mask()?;
            owner.revalidate()?;
            Ok(frame)
        };
        let clear = decode(&complete, 4)?;
        let [width, height] = clear.dimensions;
        let offset = |x: u32, y: u32| (y as usize * width as usize + x as usize) * 3;
        let mut cell = None;
        'cells: for y in (0..height.saturating_sub(1)).step_by(2) {
            for x in (0..width.saturating_sub(1)).step_by(2) {
                if [(x, y), (x + 1, y), (x, y + 1)].iter().any(|&(x, y)| {
                    let at = offset(x, y);
                    let rgb = &clear.rgb[at..at + 3];
                    rgb[0] != rgb[1] || rgb[1] != rgb[2]
                }) {
                    cell = Some((x, y));
                    break 'cells;
                }
            }
        }
        let (x, y) = cell.ok_or("predicted fixture must contain a colored chroma cell")?;
        // Mask only an odd-coordinate pixel. Its three visible neighbors share the
        // same 4:2:0 chroma cell and must lose that color before RGB conversion.
        let rectangles = [[x + 1, y + 1, 1, 1]];
        let policy = complete.mask_rectangles(clear.dimensions, &rectangles)?;
        assert_eq!(
            split.mask_rectangles(clear.dimensions, &rectangles)?,
            policy
        );
        let before = files(&split.root)?;
        let expected = decode(&complete, 4)?;
        let actual = decode(&split, 0)?;
        assert!(actual.provenance.prediction_chain.is_some());
        assert_eq!(actual.rgb, expected.rgb);
        assert_eq!(
            actual.provenance.masked_rgb_sha256,
            expected.provenance.masked_rgb_sha256
        );
        for (x, y) in [(x, y), (x + 1, y), (x, y + 1)] {
            let at = offset(x, y);
            let neighbor = &actual.rgb[at..at + 3];
            assert_eq!(neighbor, &expected.rgb[at..at + 3]);
            assert_eq!(neighbor[0], neighbor[1]);
            assert_eq!(neighbor[1], neighbor[2]);
        }
        let at = offset(x + 1, y + 1);
        assert_eq!(&actual.rgb[at..at + 3], &MASK_FILL_RGB);
        let reference = hydrate_h3(&complete.request(vec![4])?, &|| false)?;
        let answer = hydrate_h3(&split.request(vec![0])?, &|| false)?;
        assert_eq!(
            answer.frames[0].jpeg_base64,
            reference.frames[0].jpeg_base64
        );
        assert_eq!(
            answer.frames[0].receipt.privacy_mask_policy_digest,
            Some(policy)
        );
        assert_eq!(files(&split.root)?, before);
    }
    Ok(())
}
