#![forbid(unsafe_code)]
//! Canonical repair debt for pack scrub failures.
//!
//! A latest doctor receipt is a rebuildable summary. A detected defect instead remains an
//! explicit pending obligation in the ordered ledger until a separate repair/disposition
//! operation commits terminal proof. Recording the diagnosis never reads the damaged object.

use std::collections::BTreeSet;

use fss_core::{
    CanonicalEncode, CanonicalEncoder, CaptureInterval, ContentDigest, EvidenceDelta, ObjectId,
    ObligationId, ObligationState, OperationId, Plane, RegionTree,
};
use fss_pack::{PACK_KIND_METADATA, PackScrubReport, ScrubFinding};
use fss_projection_store::{
    CommitProposal, DEFAULT_MAX_DELTAS_PER_BATCH, DEFAULT_MAX_OBJECTS_PER_BATCH, FAMILY_OBLIGATION,
    ObligationPayload, OwnedPackObject, ProjectionRecordPayload, ProjectionStore,
};
use fss_runtime::authority::AuthorityCx;

use super::StorageEngine;
use crate::error::DaemonError;

mod custody;
pub(super) use custody::{RepairObligations, recover_repair_obligations};

const FINDING_ID_DOMAIN: &str = "fss.storage_integrity_finding_id.v1";
const FINDING_WITNESS_DOMAIN: &str = "fss.storage_integrity_finding.v1";
// Bound each root-last publication even when a pass diagnoses two defects per record.
const MAX_FINDINGS_PER_PROPOSAL: usize = 128;

impl StorageEngine {
    /// Publishes new repair obligations under the maintenance caller's retention gate.
    ///
    /// Repeated observations of the same immutable pack defect reuse one canonical identity,
    /// including after restart. Existing terminal records belong to their explicit resolver;
    /// neither another failure observation nor a later clean sweep rewrites that resolution.
    /// Publication failures propagate, including an indeterminate post-commit projection failure.
    pub(super) fn record_scrub_obligations(
        &mut self,
        report: &PackScrubReport,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<usize, DaemonError> {
        if self.integrity_reopen_required {
            return Err(DaemonError::InvalidConfig {
                detail:
                    "repair custody publication is indeterminate; reopen storage before retrying"
                        .to_owned(),
            });
        }
        report.verify_digest()?;
        if !report.requires_obligation {
            return Ok(0);
        }
        if report.findings.is_empty() {
            return Err(DaemonError::InvalidConfig {
                detail: "failed scrub report has no attributable repair finding".to_owned(),
            });
        }

        // Keep retention fenced until every finding in this observation has been handled.
        // An error between bounded publication waves must not permit a later clean sweep
        // to forget an unrecorded suffix in this running owner.
        self.integrity_reopen_required = true;
        let snapshot = self.projection.snapshot_latest();
        let mut seen = BTreeSet::new();
        let mut objects = Vec::new();
        let mut deltas = Vec::new();
        let mut generations = Vec::new();
        let mut bindings = Vec::new();
        let max_findings = MAX_FINDINGS_PER_PROPOSAL
            .min(DEFAULT_MAX_DELTAS_PER_BATCH)
            .min(DEFAULT_MAX_OBJECTS_PER_BATCH / 2);
        let mut published = 0;
        let mut seq = None;
        let validity = CaptureInterval::new(report.scrubbed_at_ns, report.scrubbed_at_ns)?;

        for finding in &report.findings {
            let (object_id, obligation_id, operation_id) =
                finding_identity(&self.site_id, finding)?;
            if !seen.insert(object_id.clone()) {
                continue;
            }
            let terminal_predicate = repair_predicate(finding);
            if let Some(existing) = snapshot.get_obligation(&obligation_id) {
                if existing.operation_id != operation_id
                    || existing.terminal_predicate != terminal_predicate
                {
                    return Err(DaemonError::InvalidConfig {
                        detail:
                            "storage repair obligation identity conflicts with canonical history"
                                .to_owned(),
                    });
                }
                continue;
            }

            let (prior_generation, new_generation) = self.next_object_generation(&object_id)?;
            if prior_generation.is_some() {
                // Never reinterpret a missing/corrupt projection as permission to overwrite
                // an existing canonical repair identity.
                return Err(DaemonError::InvalidConfig {
                    detail: "canonical storage repair obligation is missing from the projection"
                        .to_owned(),
                });
            }
            if self.repair_obligations.len().saturating_add(bindings.len())
                >= custody::MAX_REPAIR_BINDINGS
            {
                return Err(DaemonError::InvalidConfig {
                    detail: "repair custody inventory exceeds its bounded recovery capacity"
                        .to_owned(),
                });
            }
            let payload = ProjectionRecordPayload::Obligation(ObligationPayload {
                obligation_id: obligation_id.clone(),
                operation_id: operation_id.clone(),
                terminal_predicate,
                state: ObligationState::Pending,
                proof_digest: None,
            })
            .encode_bytes()?;
            let payload_digest = ContentDigest::sha256(&payload);
            let evidence = finding_witness(&self.site_id, report, finding)?;
            let witness_digest = ContentDigest::sha256(&evidence);
            let chunk_seq = *seq.get_or_insert_with(|| self.alloc_delta_seq());
            objects.push(OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                evidence,
                witness_digest,
            ));
            objects.push(OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                payload,
                payload_digest,
            ));
            deltas.push(EvidenceDelta {
                delta_id: format!("delta:storage-integrity:{chunk_seq}:{}", deltas.len()),
                family: FAMILY_OBLIGATION.to_owned(),
                object_id: object_id.clone(),
                prior_generation,
                new_generation,
                validity,
                plane: Plane::Effect,
                payload_digest,
                witness_digest: Some(witness_digest),
                operation_id: Some(operation_id),
            });
            generations.push((object_id, new_generation));
            bindings.push((obligation_id, finding.clone()));
            if deltas.len() >= max_findings {
                published += self.publish_scrub_obligation_batch(
                    report.report_digest,
                    chunk_seq,
                    &mut objects,
                    &mut deltas,
                    &mut generations,
                    &mut bindings,
                    cx,
                    tree,
                )?;
                seq = None;
            }
        }
        if let Some(seq) = seq {
            published += self.publish_scrub_obligation_batch(
                report.report_digest,
                seq,
                &mut objects,
                &mut deltas,
                &mut generations,
                &mut bindings,
                cx,
                tree,
            )?;
        }
        self.integrity_reopen_required = false;
        Ok(published)
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_scrub_obligation_batch(
        &mut self,
        request_digest: ContentDigest,
        seq: u64,
        objects: &mut Vec<OwnedPackObject>,
        deltas: &mut Vec<EvidenceDelta>,
        generations: &mut Vec<(ObjectId, u64)>,
        bindings: &mut Vec<(ObligationId, ScrubFinding)>,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<usize, DaemonError> {
        let count = deltas.len();
        if count == 0 {
            return Ok(0);
        }
        // A failure can follow a durable append. Reopen before trusting a partial cache.
        self.integrity_reopen_required = true;
        let receipt = self.combiner.submit_with_authority(
            cx,
            tree,
            CommitProposal {
                request_digest,
                sensor_scope: "storage:pack-integrity".to_owned(),
                objects: std::mem::take(objects),
                deltas: std::mem::take(deltas),
                batch_id_prefix: format!("storage-integrity-{seq}"),
            },
        )?;
        self.repair_obligations
            .extend(
                std::mem::take(bindings)
                    .into_iter()
                    .map(|(id, mut finding)| {
                        // Diagnostic prose stays in the immutable witness, not the bounded scope cache.
                        finding.detail = String::new();
                        (
                            id,
                            custody::RepairBinding {
                                finding,
                                committed_sequence: receipt.commit_sequence,
                            },
                        )
                    }),
            );
        for (object_id, generation) in std::mem::take(generations) {
            self.record_object_generation(object_id, generation)?;
        }
        Ok(count)
    }
}

/// Observation timestamps, sweep numbers, diagnostics and report digests are deliberately
/// excluded: they change on retries without changing the defect in an immutable sealed pack.
fn finding_identity(
    site_id: &str,
    finding: &ScrubFinding,
) -> Result<(ObjectId, ObligationId, OperationId), DaemonError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(FINDING_ID_DOMAIN);
    encoder.text(site_id);
    encoder.u64(u64::from(finding.pack_id.epoch));
    encoder.u64(finding.pack_id.seq);
    encoder.u64(finding.offset);
    encoder.tag(finding.kind.to_tag());
    encoder.bool(finding.digest.is_some());
    if let Some(digest) = finding.digest {
        encoder.digest(digest);
    }
    let identity = ContentDigest::sha256(&encoder.finish_checked()?).to_text();
    Ok((
        ObjectId::parse(format!("obj:storage-integrity:{identity}"))?,
        ObligationId::parse(format!("obligation:storage-integrity:{identity}"))?,
        OperationId::parse(format!("operation:storage-repair:{identity}"))?,
    ))
}

fn repair_predicate(finding: &ScrubFinding) -> String {
    let object = finding
        .digest
        .map_or_else(|| "unattributed".to_owned(), |digest| digest.to_text());
    format!(
        "Commit proof of verified repair or explicit irrecoverable custody disposition for sealed pack {}:{} at offset {} (failure_kind={}, object={object}).",
        finding.pack_id.epoch,
        finding.pack_id.seq,
        finding.offset,
        finding.kind.to_tag(),
    )
}

/// Self-contained diagnosis, bound to the validated report that observed it. The raw finding
/// is evidence; it is never used as the terminal proof of a repair that has not happened.
fn finding_witness(
    site_id: &str,
    report: &PackScrubReport,
    finding: &ScrubFinding,
) -> Result<Vec<u8>, DaemonError> {
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.canonical.v1");
    encoder.text(FINDING_WITNESS_DOMAIN);
    encoder.text(site_id);
    encoder.digest(report.report_digest);
    report.scrubbed_at_ns.encode_canonical(&mut encoder);
    encoder.u64(report.cycle_number);
    finding.encode_canonical(&mut encoder);
    Ok(encoder.finish_checked()?)
}

#[cfg(test)]
mod tests;
