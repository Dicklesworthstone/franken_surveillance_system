#![forbid(unsafe_code)]
//! A completion witness must bind an actual, previously ledgered import publication.

mod parts;

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{CanonicalEncode, ContentDigest, EvidenceDeltaBatch, Plane};
use fss_object::ObjectManifest;
use fss_publication::{
    ROOT_REACHABILITY_DELTA_PREFIX, ROOT_REACHABILITY_FAMILY, SlotName, root_reachability_batch_id,
    root_reachability_object_id,
};

use super::{FileImportManifest, FileIngestError, checkpoint, invalid};
use crate::ReplayCx;
use crate::retained_source::RetainedSource;

const STAGE: &str = "file_retained:root_binding";

/// Verify bounded metadata/authority membership, not detection quality or full source bytes.
/// Source/segment reads still verify their actual chunks through the existing retained reader.
pub(super) fn verify(
    deployment: &dyn RetainedSource,
    slot: &SlotName,
    import_root: ContentDigest,
    manifest_digest: ContentDigest,
    completion: &EvidenceDeltaBatch,
    manifest: &FileImportManifest,
    cx: &ReplayCx,
) -> Result<(), FileIngestError> {
    verify_with_context(
        deployment,
        slot,
        import_root,
        manifest_digest,
        completion,
        manifest,
        Some(cx),
    )
}

/// The compatibility reader accepts only ordinary file imports whose custody can be proven
/// with the open deployment. Packet and transport adapters require their context-bound verifier.
pub(in crate::ingest) fn verify_legacy_file(
    deployment: &dyn RetainedSource,
    slot: &SlotName,
    import_root: ContentDigest,
    manifest_digest: ContentDigest,
    completion: &EvidenceDeltaBatch,
    manifest: &FileImportManifest,
) -> Result<(), FileIngestError> {
    if manifest.adapter_id != super::super::file_adapter::ADP_FILE_ROW_ID
        && manifest.adapter_id != "ADP-WYZE-V4-LAB-001"
    {
        return Err(invalid(
            "recording originals require a context-bound retained read",
        ));
    }
    verify_with_context(
        deployment,
        slot,
        import_root,
        manifest_digest,
        completion,
        manifest,
        None,
    )
}

fn verify_with_context(
    deployment: &dyn RetainedSource,
    slot: &SlotName,
    import_root: ContentDigest,
    manifest_digest: ContentDigest,
    completion: &EvidenceDeltaBatch,
    manifest: &FileImportManifest,
    cx: Option<&ReplayCx>,
) -> Result<(), FileIngestError> {
    let check = || cx.map_or(Ok(()), |cx| checkpoint(cx, STAGE));
    check()?;
    let root_bytes = deployment.read_object(import_root)?;
    let root = ObjectManifest::from_canonical_bytes(&root_bytes)?;
    deployment.check_publication(slot, import_root, root.children().len())?;
    if root.root() != import_root
        || root.kind() != slot.as_str()
        || root.metadata_digest() != Some(manifest_digest)
    {
        return Err(invalid(
            "publication root does not bind the exact import metadata",
        ));
    }
    let reachability = check_reachability(
        deployment,
        slot,
        import_root,
        completion.new_anchor.commit_sequence,
    )?;
    let ledger = deployment.ledger();
    let held: BTreeSet<_> = root.children().iter().copied().collect();
    let ledgered: BTreeSet<_> = reachability.children.iter().copied().collect();
    if !held.is_subset(&ledgered) {
        return Err(invalid(
            "root children are absent from its ledgered closure",
        ));
    }
    // Typed parts are independent roots, never native aggregate children. Resolve only their
    // bounded manifests and ledger proofs; source bytes are verified at their read boundary.
    let (held, first_publication) = if manifest.part_roots.is_empty() {
        (held, reachability.new_anchor.commit_sequence)
    } else {
        parts::resolve(
            deployment,
            slot,
            &root,
            manifest,
            reachability.new_anchor.commit_sequence,
            &check,
        )?
    };
    if completion
        .children
        .iter()
        .any(|digest| *digest != import_root && !held.contains(digest))
    {
        return Err(invalid(
            "import completion references content outside its publication",
        ));
    }
    let chunks: BTreeSet<_> = manifest.ordered_chunks.iter().copied().collect();
    if !chunks.is_subset(&held) {
        return Err(invalid(
            "import source chunks are outside the publication root",
        ));
    }
    let custody = ObjectManifest::new("custody", chunks, None)?;
    if !held.contains(&custody.root()) {
        return Err(invalid(
            "import custody manifest is outside the publication root",
        ));
    }
    check()?;
    if deployment.read_object_bounded(custody.root(), custody.canonical_bytes().len())?
        != custody.canonical_bytes()
    {
        return Err(invalid(
            "import custody manifest disagrees with source chunk identities",
        ));
    }

    // Resolve all capsule identities in one history pass. Do not hydrate every capsule or
    // source chunk on every retained segment read; their consumers perform exact byte checks.
    let prefix = completion
        .batch_id
        .as_str()
        .strip_suffix("manifest")
        .ok_or_else(|| invalid("invalid completing import batch identity"))?;
    let mut capsules = BTreeMap::new();
    let mut initial_custody = false;
    let import_hex = slot
        .as_str()
        .strip_prefix("fi-")
        .ok_or_else(|| invalid("invalid import slot identity"))?;
    let import_object = format!("object:file-import:{import_hex}");
    for batch in ledger.batches() {
        check()?;
        let is_capsule_batch = batch
            .batch_id
            .as_str()
            .strip_prefix(prefix)
            .and_then(|suffix| suffix.strip_prefix('c'))
            .is_some_and(|index| {
                !index.is_empty() && index.bytes().all(|byte| byte.is_ascii_digit())
            });
        if !is_capsule_batch {
            continue;
        }
        if batch.new_anchor.commit_sequence >= first_publication {
            return Err(invalid(
                "capsule authority must precede import root publication",
            ));
        }
        let children: BTreeSet<_> = batch.children.iter().copied().collect();
        for delta in &batch.deltas {
            check()?;
            if delta.family == "file_import" && delta.object_id.as_str() == import_object {
                if initial_custody
                    || delta.plane != Plane::Authority
                    || delta.prior_generation.is_some()
                    || delta.new_generation != 1
                    || delta.payload_digest != custody.root()
                    || !children.contains(&custody.root())
                {
                    return Err(invalid(
                        "initial import authority disagrees with source custody",
                    ));
                }
                initial_custody = true;
            } else if delta.family == "sensor_capsule"
                && (delta.plane != Plane::Authority
                    || delta.prior_generation.is_some()
                    || delta.new_generation != 1
                    || !children.contains(&delta.payload_digest)
                    || !held.contains(&delta.payload_digest)
                    || capsules
                        .insert(delta.object_id.as_str(), delta.payload_digest)
                        .is_some())
            {
                return Err(invalid(
                    "capsule authority is duplicated or outside import custody",
                ));
            }
        }
    }
    if !initial_custody || capsules.len() != manifest.capsule_ids.len() {
        return Err(invalid(
            "import manifest and capsule authority have different membership",
        ));
    }
    for capsule_id in &manifest.capsule_ids {
        check()?;
        let object = format!("object:capsule:{}", capsule_id.as_str());
        if !capsules.contains_key(object.as_str()) {
            return Err(invalid("manifest capsule lacks authority in this import"));
        }
    }
    // A synchronous regular-file reader has no separate source archive to resolve.
    let Some(cx) = cx else { return Ok(()) };
    super::super::http_import::verify_membership(
        deployment, manifest, &held, &capsules, import_hex, cx,
    )?;
    super::super::rtsp_import::verify_membership(
        deployment, manifest, &held, &capsules, import_hex, cx,
    )?;
    super::super::rtsp_import::verify_catalog_membership(
        deployment, manifest, &held, &capsules, import_hex, cx,
    )?;
    super::super::rtsp_import::replay::verify_membership(
        deployment, manifest, &held, &capsules, import_hex, cx,
    )?;
    super::super::rtsp_jpeg_import::verify_membership(
        deployment, manifest, &held, &capsules, import_hex, cx,
    )?;
    super::super::mpeg_ts_import::verify_membership(
        deployment, manifest, &held, &capsules, import_hex, cx,
    )?;
    check()?;
    Ok(())
}

/// A current, canonical reachability claim must already exist at the consuming publication.
/// Shared by the aggregate and its typed parts; returning the batch preserves its exact order.
pub(crate) fn check_reachability<'a>(
    deployment: &'a dyn RetainedSource,
    slot: &SlotName,
    root: ContentDigest,
    before: u64,
) -> Result<&'a EvidenceDeltaBatch, FileIngestError> {
    let reachability_id = root_reachability_batch_id(slot)
        .map_err(|_| invalid("import slot has no reachability identity"))?;
    let object_id = root_reachability_object_id(slot)
        .map_err(|_| invalid("import slot has no reachability object identity"))?;
    let ledger = deployment.ledger();
    let reachability = ledger
        .batches()
        .iter()
        .find(|batch| batch.batch_id == reachability_id)
        .ok_or_else(|| invalid("durable import root has no committed reachability proof"))?;
    if reachability.new_anchor.commit_sequence >= before {
        return Err(invalid("root reachability must precede its consumer"));
    }
    let [claim] = reachability.deltas.as_slice() else {
        return Err(invalid("root reachability is not one canonical claim"));
    };
    if claim.delta_id != format!("{ROOT_REACHABILITY_DELTA_PREFIX}{}", slot.as_str())
        || claim.object_id != object_id
        || claim.family != ROOT_REACHABILITY_FAMILY
        || claim.plane != Plane::Authority
        || claim.prior_generation.is_some()
        || claim.new_generation != 1
        || claim.payload_digest != root
        || claim.witness_digest.is_some()
        || claim.operation_id.is_some()
    {
        return Err(invalid(
            "root reachability claim disagrees with the import witness",
        ));
    }
    let current = ledger
        .current()
        .objects
        .get(&object_id)
        .ok_or_else(|| invalid("root reachability is no longer current"))?;
    if current.generation != 1
        || current.family != ROOT_REACHABILITY_FAMILY
        || current.plane != Plane::Authority
        || current.payload_digest != root
    {
        return Err(invalid(
            "import root reachability is retracted or superseded",
        ));
    }
    Ok(reachability)
}
