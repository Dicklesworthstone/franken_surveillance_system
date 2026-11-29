#![forbid(unsafe_code)]
//! Bounded canonical recovery and exact-object validation for repair custody.

use fss_core::{CanonicalDecoder, ObjectRevision};
use fss_ledger::{MerkleEpochLedger, ReceiptProofBudget, ReceiptProofUsage};
use fss_pack::ScrubFailureKind;
use fss_projection_store::{MvccProjectionStore, ProjectedObligation};

use super::*;

const MAX_METADATA_BYTES: u64 = 128 * 1024;
pub(super) const MAX_RECOVERY_METADATA_BYTES: u64 = 64 * 1024 * 1024;

pub(super) fn proof_budget() -> ReceiptProofBudget {
    ReceiptProofBudget {
        max_epochs: 65_536,
        max_records: 1_048_576,
        max_bytes: 128 * 1024 * 1024,
    }
}

pub(super) fn charge_proof(budget: &mut ReceiptProofBudget, usage: ReceiptProofUsage) {
    budget.max_epochs = budget.max_epochs.saturating_sub(usage.epochs_scanned);
    budget.max_records = budget.max_records.saturating_sub(usage.records_verified);
    budget.max_bytes = budget.max_bytes.saturating_sub(usage.bytes_read);
}

/// The projection supplies a lookup sequence; the canonical batch proves the witness link.
/// The witness must reproduce every stable diagnosis identity. Orphans and predicate text
/// cannot grant a scope. One cumulative budget covers all proof and object reads.
pub(in crate::storage) fn recover_repair_obligations(
    packs: &PackStore,
    ledger: &MerkleEpochLedger,
    canonical: &BTreeMap<ObjectId, ObjectRevision>,
    projection: &MvccProjectionStore,
    site_id: &str,
) -> Result<RepairObligations, DaemonError> {
    let snapshot = projection.snapshot_latest();
    let mut groups = BTreeMap::<u64, Vec<(&ObjectId, &ObjectRevision, ObligationId)>>::new();
    let mut count = 0_usize;
    for (id, revision) in canonical {
        let Some(identity) = id.as_str().strip_prefix(OBJECT_PREFIX) else {
            continue;
        };
        count += 1;
        if count > MAX_REPAIR_BINDINGS
            || revision.family != FAMILY_OBLIGATION
            || revision.plane != Plane::Effect
        {
            return Err(invalid_binding(
                "canonical repair custody inventory is invalid or exceeds its bound",
            ));
        }
        let obligation_id =
            ObligationId::parse(format!("obligation:storage-integrity:{identity}"))?;
        let obligation = snapshot.get_obligation(&obligation_id).ok_or_else(|| {
            invalid_binding("canonical repair custody binding is missing its projection")
        })?;
        groups
            .entry(obligation.committed_sequence)
            .or_default()
            .push((id, revision, obligation_id));
    }
    let metadata_budget = PackReadBudget::new(MAX_RECOVERY_METADATA_BYTES);
    let mut proof_budget = proof_budget();
    let mut recovered = BTreeMap::new();
    for (sequence, identities) in groups {
        let verified = ledger
            .verified_batch_at(sequence, proof_budget)?
            .ok_or_else(|| {
                invalid_binding("repair custody binding does not name a retained canonical batch")
            })?;
        charge_proof(&mut proof_budget, verified.proof.usage);
        let deltas: BTreeMap<_, _> = verified
            .batch
            .deltas
            .iter()
            .map(|delta| (&delta.object_id, delta))
            .collect();
        for (id, revision, obligation_id) in identities {
            let delta = deltas.get(id).ok_or_else(|| {
                invalid_binding("repair custody batch omits its canonical object")
            })?;
            let obligation = snapshot
                .get_obligation(&obligation_id)
                .ok_or_else(|| invalid_binding("repair custody projection disappeared"))?;
            let finding = verify_binding(
                packs,
                site_id,
                delta,
                revision,
                obligation,
                &metadata_budget,
            )?;
            recovered.insert(
                obligation_id,
                RepairBinding {
                    finding,
                    committed_sequence: sequence,
                },
            );
        }
    }
    Ok(recovered)
}

fn read_metadata(
    packs: &PackStore,
    digest: ContentDigest,
    budget: &PackReadBudget,
) -> Result<Vec<u8>, DaemonError> {
    let location = packs
        .lookup(&digest)?
        .ok_or_else(|| invalid_binding("repair custody metadata is missing"))?;
    if location.object_kind != PACK_KIND_METADATA || location.len > MAX_METADATA_BYTES {
        return Err(invalid_binding(
            "repair custody witness or payload is not bounded metadata",
        ));
    }
    Ok(packs.read_verified_with_budget(&digest, budget)?)
}

pub(super) fn verify_binding(
    packs: &PackStore,
    site_id: &str,
    delta: &EvidenceDelta,
    revision: &ObjectRevision,
    obligation: &ProjectedObligation,
    budget: &PackReadBudget,
) -> Result<ScrubFinding, DaemonError> {
    if delta.family != FAMILY_OBLIGATION
        || delta.plane != Plane::Effect
        || &ObjectRevision::from(delta) != revision
        || delta.operation_id.as_ref() != Some(&obligation.operation_id)
    {
        return Err(invalid_binding(
            "repair custody delta conflicts with canonical head state",
        ));
    }
    // Projection keys alone do not prove which canonical object supplied this row. A
    // same-batch alias cannot turn this object's pending payload into a verified release.
    let bytes = read_metadata(packs, delta.payload_digest, budget)?;
    let ProjectionRecordPayload::Obligation(payload) =
        ProjectionRecordPayload::decode_bytes(&bytes)?
    else {
        return Err(invalid_binding(
            "repair custody canonical payload is not an obligation",
        ));
    };
    if payload.obligation_id != obligation.obligation_id
        || payload.operation_id != obligation.operation_id
        || payload.terminal_predicate != obligation.terminal_predicate
        || payload.state != obligation.state
        || payload.proof_digest != obligation.proof_digest
    {
        return Err(invalid_binding(
            "repair custody projection differs from its exact canonical payload",
        ));
    }
    let digest = delta.witness_digest.ok_or_else(|| {
        invalid_binding("repair custody delta is missing its typed diagnosis witness")
    })?;
    let bytes = read_metadata(packs, digest, budget)?;
    let mut finding = decode_finding_witness(&bytes, site_id)?;
    let (object_id, obligation_id, operation_id) = finding_identity(site_id, &finding)?;
    if object_id != delta.object_id
        || obligation_id != obligation.obligation_id
        || operation_id != obligation.operation_id
        || repair_predicate(&finding) != obligation.terminal_predicate
    {
        return Err(invalid_binding(
            "repair custody witness does not bind the canonical diagnosis identity",
        ));
    }
    // The authoritative scope excludes diagnostic prose. Keep that prose in its bounded
    // immutable witness instead of retaining up to 64 KiB per binding in the live cache.
    finding.detail = String::new();
    Ok(finding)
}

fn decode_finding_witness(bytes: &[u8], site_id: &str) -> Result<ScrubFinding, DaemonError> {
    let mut decoder = CanonicalDecoder::new(bytes);
    if decoder.text()? != "fss.canonical.v1"
        || decoder.text()? != FINDING_WITNESS_DOMAIN
        || decoder.text()? != site_id
    {
        return Err(invalid_binding(
            "repair custody witness domain or site does not match",
        ));
    }
    let _report_digest = decoder.digest()?;
    let _observed_at = decoder.i128()?;
    let _cycle = decoder.u64()?;
    let epoch = u32::try_from(decoder.u64()?)
        .map_err(|_| invalid_binding("repair custody pack epoch is out of range"))?;
    let pack_id = PackId::new(epoch, decoder.u64()?);
    let digest = if decoder.bool()? {
        Some(decoder.digest()?)
    } else {
        None
    };
    let offset = decoder.u64()?;
    let kind = match decoder.tag()? {
        1 => ScrubFailureKind::MissingPackFile,
        2 => ScrubFailureKind::CorruptFooter,
        3 => ScrubFailureKind::InvalidRecordHeader,
        4 => ScrubFailureKind::CrcMismatch,
        5 => ScrubFailureKind::ObjectDigestMismatch,
        6 => ScrubFailureKind::WholePackDigestMismatch,
        7 => ScrubFailureKind::IoError,
        _ => {
            return Err(invalid_binding(
                "repair custody witness has an unknown finding kind",
            ));
        }
    };
    let detail = decoder.text()?.to_owned();
    decoder.ensure_finished()?;
    Ok(ScrubFinding {
        pack_id,
        digest,
        offset,
        kind,
        detail,
    })
}
