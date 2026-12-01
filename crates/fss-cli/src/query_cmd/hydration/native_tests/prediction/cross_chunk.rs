#![forbid(unsafe_code)]
//! Replay real AVC/HEVC prediction across independently committed daemon chunks.
//! The selected frame remains one output even when earlier source chunks are required.

use super::*;

mod chroma;
mod event;
mod transport;

type Chunks = Vec<(VirtualRootRecord, FootageImportPayload)>;

fn split_stream(codec: MediaCodec, bytes: &[u8]) -> Test<(Fixture, Chunks)> {
    let frames = samples(codec, bytes);
    assert!(frames.len() >= 5);
    assert!(frames[0].1);
    assert!(frames[1..5].iter().all(|(_, keyframe)| !keyframe));
    Fixture::from_chunked_frames(codec, frames[..5].to_vec(), 2)
}

#[test]
fn native_h3_cross_chunk_avc_hevc_matches_exact_single_chunk_pixels_and_accounts_dependencies()
-> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        let frames = samples(codec, bytes);
        let complete = Fixture::from_frames(codec, frames[..5].to_vec())?;
        let reference = hydrate_h3(&complete.request(vec![4])?, &|| false)?;
        let expected = &reference.frames[0];
        let (split, chunks) = split_stream(codec, bytes)?;
        assert_eq!(chunks.len(), 3);
        let mut request = split.request(vec![0])?;
        request.limits.max_h3_frames = 1;
        let before = files(&split.root)?;
        let answer = hydrate_h3(&request, &|| false)?;
        assert_eq!(answer.frames.len(), 1);
        let output = &answer.frames[0];
        let source = output
            .receipt
            .native_source
            .as_ref()
            .ok_or("missing native source")?;
        let expected_source = expected
            .receipt
            .native_source
            .as_ref()
            .ok_or("missing reference")?;
        assert_eq!(source.frame_index, 0);
        assert_eq!(source.sequence, 5);
        assert_eq!(source.source_digest, ContentDigest::sha256(&frames[4].0));
        assert_eq!(source.media_chunk_digest, split.import.import_id);
        assert_eq!(output.receipt.source_import_id, split.import.import_id);
        assert_eq!(source.root_id, split.record.root_id);
        assert_eq!(source.prediction_start, None);
        assert_eq!(source.masked_rgb_sha256, expected_source.masked_rgb_sha256);
        assert_eq!(output.jpeg_base64, expected.jpeg_base64);
        assert_eq!(
            output.receipt.source_dimensions,
            expected.receipt.source_dimensions
        );
        assert!(
            output
                .receipt
                .to_json()
                .contains(crate::query_cmd::hydration::NATIVE_CROSS_CHUNK_H3_RECEIPT_DOMAIN,)
        );
        assert!(output.receipt.to_json().contains("\"predictionChain\":"));
        assert!(
            !output
                .receipt
                .to_json()
                .contains("\"predictionStartFrameIndex\":")
        );
        let chain = source
            .prediction_chain
            .as_ref()
            .ok_or("missing cross-chunk proof")?;
        assert_eq!(chain.len(), chunks.len());
        let mut frame_offset = 0;
        let mut previous_commit = 0;
        for (chunk, (root, import)) in chain.iter().zip(&chunks) {
            assert_eq!(chunk.root_id, root.root_id);
            assert_eq!(chunk.root_record_digest, root.record_digest());
            assert_eq!(chunk.root_generation, root.generation);
            assert_eq!(chunk.media_chunk_digest, import.import_id);
            assert_eq!(Some(chunk.import_metadata_digest), root.metadata_digest);
            assert!(chunk.import_commit_sequence > previous_commit);
            previous_commit = chunk.import_commit_sequence;
            assert_eq!(chunk.first_frame_index, 0);
            assert_eq!(chunk.frame_count as u64, import.capsule_count);
            assert_eq!(chunk.first_sequence, frame_offset as u64 + 1);
            assert_eq!(
                chunk.last_sequence,
                frame_offset as u64 + chunk.frame_count as u64
            );
            let expected_digests = frames[frame_offset..frame_offset + chunk.frame_count]
                .iter()
                .map(|(sample, _)| ContentDigest::sha256(sample))
                .collect::<Vec<_>>();
            assert_eq!(chunk.source_digests, expected_digests);
            assert!(chunk.event_hold_proofs.is_empty());
            for digest in [
                chunk.root_record_digest,
                chunk.media_chunk_digest,
                chunk.import_metadata_digest,
            ]
            .into_iter()
            .chain(chunk.source_digests.iter().copied())
            {
                assert!(answer.proof_pointers.contains(&digest.to_text()));
            }
            frame_offset += chunk.frame_count;
        }
        assert_eq!(frame_offset, 5);
        let source_bytes: u64 = chunks.iter().map(|(_, import)| import.total_bytes).sum();
        assert!(
            answer.budget.media_bytes_read >= source_bytes * 2,
            "every used chunk is charged at admission and final custody rehash"
        );
        assert_eq!(
            answer.budget.decode_work_units,
            reference.budget.decode_work_units
        );
        assert!(answer.budget.media_bytes_read > reference.budget.media_bytes_read);
        assert_eq!(files(&split.root)?, before);

        // The dependency receipt and its serialized size participate in the normal
        // payload quote. A denied complete result never releases a subset of the frames.
        request.budget_tokens = Some(answer.budget.vector.tokens.saturating_sub(1));
        assert!(matches!(
            hydrate_h3(&request, &|| false),
            Err(HydrationError::BoundsExceeded(_))
        ));
        assert_eq!(files(&split.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h3_cross_chunk_privacy_is_applied_before_rgb_crop_and_downscale() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        let frames = samples(codec, bytes);
        let complete = Fixture::from_frames(codec, frames[..5].to_vec())?;
        let (split, _) = split_stream(codec, bytes)?;
        let clear = hydrate_h3(&complete.request(vec![4])?, &|| false)?;
        let [width, height] = clear.frames[0].receipt.source_dimensions;
        let rectangles = [[0, 0, width, height]];
        let policy = split.mask_rectangles([width, height], &rectangles)?;
        assert_eq!(
            complete.mask_rectangles([width, height], &rectangles)?,
            policy
        );
        let crop = CropBox {
            x: 0,
            y: 0,
            width: width / 2,
            height,
        };
        let mut reference_request = complete.request(vec![4])?;
        reference_request.crop_box = Some(crop);
        reference_request.limits.max_dimension = 64;
        let expected = hydrate_h3(&reference_request, &|| false)?;
        let mut request = split.request(vec![0])?;
        request.crop_box = Some(crop);
        request.limits.max_dimension = 64;
        request.limits.max_h3_frames = 1;
        let before = files(&split.root)?;
        let answer = hydrate_h3(&request, &|| false)?;
        let receipt = &answer.frames[0].receipt;
        let native = receipt
            .native_source
            .as_ref()
            .ok_or("missing masked source")?;
        assert_eq!(receipt.privacy_mask_policy_digest, Some(policy));
        assert_eq!(
            native.masked_rgb_sha256,
            ContentDigest::sha256(&MASK_FILL_RGB.repeat(width as usize * height as usize),)
        );
        assert_eq!(answer.frames[0].jpeg_base64, expected.frames[0].jpeg_base64);
        assert!(receipt.width <= 64 && receipt.height <= 64);
        assert_eq!(receipt.crop_box, Some(crop));
        let encoded = decode_base64(&answer.frames[0].jpeg_base64)?;
        let limits = DecodeLimits::default();
        let mut budget = DecodeBudget::new(limits.luma_work_bound());
        let decoded = decode_luma(
            &encoded,
            ContentDigest::sha256(&encoded).bytes(),
            ComponentInterpretation::YCbCr,
            limits,
            &mut budget,
        )?;
        assert!(
            decoded
                .pixels()
                .iter()
                .all(|pixel| pixel.abs_diff(MASK_FILL_LUMA) <= 2)
        );
        assert_eq!(files(&split.root)?, before);
    }
    Ok(())
}

#[test]
fn native_h3_cross_chunk_refuses_deleted_retired_or_corrupt_predecessors() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        for fault in 0..5 {
            let (fixture, chunks) = split_stream(codec, bytes)?;
            let (predecessor, import) = &chunks[1];
            match fault {
                0 => {
                    let frames = samples(codec, bytes);
                    let mut log = ObjectTombstoneLog::open(
                        &fixture.root.join("objects/roots/object-tombstones.fssr"),
                        DurabilityMode::Fsync,
                    )?;
                    let _ = log.append_batch(&[(
                        ContentDigest::sha256(&frames[2].0),
                        ContentDigest::sha256(b"delete exact predictor member"),
                    )])?;
                }
                1 => {
                    fixture.delete(DeletionTarget::FootageImport(import.import_id), "predictor")?
                }
                2 => fixture.corrupt(import.import_id)?,
                3 => {
                    let packs = PackStore::open(&fixture.root, PackConfig::default())?;
                    let _ = packs.tombstone_root(
                        &predecessor.root_id,
                        ContentDigest::sha256(b"retire predictor"),
                    )?;
                }
                _ => {
                    let mut changed = import.clone();
                    changed.stream_id = StreamId::parse("stream:native:retargeted")?;
                    let _ = fixture.append(
                        ObjectId::parse(format!("obj:footage:{}", predecessor.root_id))?,
                        FAMILY_FOOTAGE_IMPORT,
                        ProjectionRecordPayload::FootageImport(changed),
                        Some(import.import_id),
                        &[],
                    )?;
                }
            }
            let before = files(&fixture.root)?;
            assert!(
                hydrate_h3(&fixture.request(vec![0])?, &|| false).is_err(),
                "a surviving target must not hide predecessor fault {fault} for {codec:?}"
            );
            assert_eq!(files(&fixture.root)?, before);
        }
    }
    Ok(())
}

#[test]
fn native_h3_cross_chunk_final_owner_rehashes_predecessor_media_and_metadata() -> Test {
    for (codec, bytes) in [(MediaCodec::H264, AVC), (MediaCodec::H265, HEVC)] {
        for metadata in [false, true] {
            let (fixture, chunks) = split_stream(codec, bytes)?;
            let request = fixture.request(vec![0])?;
            let cx = build_readonly_cx(
                &fixture.root,
                &request.principal,
                &request.capabilities.granted_capabilities,
            )?;
            let cancelled = || false;
            let owner = open_readonly_source(&fixture.root, &cx, &cancelled)?;
            let native = NativeRetainedImport::open(&owner, fixture.import.import_id)?
                .ok_or("missing selected native chunk")?;
            let frame = native.decode_frame(0, &cancelled)?;
            assert!(frame.provenance.prediction_chain.is_some());
            let digest = if metadata {
                chunks[0]
                    .0
                    .metadata_digest
                    .ok_or("missing predictor metadata")?
            } else {
                chunks[0].1.import_id
            };
            fixture.corrupt(digest)?;
            assert!(
                owner.revalidate().is_err(),
                "a decoded predecessor remains inside the final custody closure"
            );
        }
    }
    Ok(())
}

#[test]
fn native_h3_cross_chunk_predecessor_reads_cannot_refill_the_owner_allowance() -> Test {
    let (fixture, _) = split_stream(MediaCodec::H264, AVC)?;
    let request = fixture.request(vec![0])?;
    let cx = build_readonly_cx(
        &fixture.root,
        &request.principal,
        &request.capabilities.granted_capabilities,
    )?;
    let cancelled = || false;
    let admitted = {
        let owner = open_readonly_source(&fixture.root, &cx, &cancelled)?;
        let _native = NativeRetainedImport::open(&owner, fixture.import.import_id)?
            .ok_or("missing selected native chunk")?;
        owner.usage()
    };
    let limits = ImmutableRetainedReadLimits {
        snapshot: fss_reference::agent_orient::OrientLimits::default(),
        max_read_bytes: crate::query_cmd::hydration::MAX_HYDRATION_READ_BYTES,
        max_read_objects: usize::try_from(admitted.read_objects)?,
    };
    let before = files(&fixture.root)?;
    let owner = ImmutableRetainedSource::open_cancellable(&fixture.root, limits, &cx, &cancelled)?;
    let native = NativeRetainedImport::open(&owner, fixture.import.import_id)?
        .ok_or("missing selected native chunk")?;
    assert_eq!(owner.usage().read_objects, admitted.read_objects);
    assert!(
        native.decode_frame(0, &cancelled).is_err(),
        "predecessors must use the allowance already consumed by target admission"
    );
    assert!(
        owner.revalidate().is_err(),
        "exhaustion poisons the same read owner"
    );
    assert_eq!(files(&fixture.root)?, before);
    Ok(())
}
