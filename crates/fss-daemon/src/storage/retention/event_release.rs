#![forbid(unsafe_code)]
//! Explicit release of one terminal incident's complete native recording-pin closure.
//!
//! A preview grants nothing. The writer repeats canonical event and hold admission under
//! the retention gate, then publishes every approved release in one proposal. Source bytes,
//! unrelated holds, repair obligations and catalog references are never removed here.

#[cfg(test)]
mod tests;

use fss_core::event::MAX_LINEAGE_DEPTH;
use fss_core::{EventId, ObjectRevision, RuntimeGrant, reference_contract_basis};
use fss_ledger::{MAX_RECEIPT_BATCH_SELECTION, ReceiptProofBudget};
use fss_projection_store::{ProjectedHold, ProjectionAnchor, PublishedCanonicalBatchSet};
use fss_runtime::authority::AuthorityError;

use super::*;
use crate::storage::events::EventAdmission;

const APPROVAL_DOMAIN: &str = "fss.daemon.event_hold_release.v1";
const MAX_RELEASE_HOLDS: usize = 256;
const MAX_HOLD_SCAN_ROWS: usize = 65_536;
const MAX_HOLD_HISTORY_DELTAS: usize = 65_536;
const MAX_HOLD_OBJECT_BYTES: u64 = 4 * 1024;
const MAX_HOLD_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EVENT_BYTES: u64 = 1024 * 1024;

/// One exact active native incident pin selected for an atomic release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventHoldReleaseEntry {
    /// Stable hold identity, derived from this incident and target.
    pub hold_id: String,
    /// Exact protected source digest; this operation does not delete it.
    pub target_digest: ContentDigest,
    /// Current canonical hold-object generation.
    pub generation: u64,
    /// Canonical commit that published the current hold generation.
    pub committed_sequence: u64,
    /// Original source-validity interval, preserved without inventing an execution timestamp.
    pub validity: CaptureInterval,
}

/// Read-only, bounded plan for one terminal incident at one complete canonical head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventHoldReleasePreview {
    /// Deployment identity from the exclusively owned storage engine.
    pub deployment_id: String,
    /// Physical deployment scope without disclosing its absolute path.
    pub deployment_root_digest: ContentDigest,
    /// Current registered contract basis.
    pub contract_basis_digest: ContentDigest,
    /// Principal whose explicit retention authority produced this preview.
    pub principal_id: String,
    /// Terminal incident identity.
    pub event_id: EventId,
    /// Exact immutable terminal revision.
    pub event_revision: u64,
    /// Digest of the complete retained event revision.
    pub event_digest: ContentDigest,
    /// Independently verified terminal state, Resolved or Rejected.
    pub state: EventState,
    /// Exact canonical state and history cut used for every entry.
    pub head: ProjectionAnchor,
    /// Complete active native pin closure, sorted by stable hold identity.
    pub holds: Vec<EventHoldReleaseEntry>,
    /// Approval of this entire preview; does not confer a capability.
    pub approval_digest: ContentDigest,
}

/// Durable release outcome. Releasing protection is distinct from deleting or reclaiming bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventHoldReleaseReport {
    /// Exact precommit plan that was independently revalidated.
    pub preview: EventHoldReleasePreview,
    /// Pins changed from active to inactive by this operation.
    pub released_holds: usize,
    /// Canonical atomic commit, absent only when the approved closure was already empty.
    pub receipt: Option<StorageCommitReceipt>,
    /// Optional postcommit cache refresh refusal. The durable receipt remains authoritative;
    /// reopening is required before this owner may perform retention deletion again.
    pub retention_refresh_failure: Option<String>,
}

impl StorageEngine {
    /// Verifies a terminal event and its complete native incident-pin closure without writing.
    ///
    /// Both the event lineage and current hold payloads must have retained canonical proofs.
    /// Inactive pins are also verified so an omitted or changed projection row cannot create
    /// a false empty closure. A finite scan, metadata allowance and history proof bound apply.
    pub fn preview_event_hold_release(
        &self,
        event: &EventId,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<EventHoldReleasePreview, DaemonError> {
        require_retention(cx, tree, event, RuntimeGrant::RetentionPrepare)?;
        let _guard = self
            .retention_gate
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "retention_gate",
            })?;
        self.event_hold_release_preview(event, cx, tree)
    }

    /// Atomically releases exactly the approved terminal incident pins, without deleting bytes.
    ///
    /// Any intervening canonical commit invalidates the approval. Retrying an old successful
    /// approval therefore refuses; a newly verified empty preview is an explicit no-op and
    /// appends no history. A failed or ambiguous commit must be reconciled by inspecting the
    /// current canonical state, never by assuming that no release happened.
    pub fn release_event_holds(
        &mut self,
        event: &EventId,
        approval: ContentDigest,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<EventHoldReleaseReport, DaemonError> {
        require_retention(cx, tree, event, RuntimeGrant::RetentionCommit)?;
        for grant in [
            RuntimeGrant::LedgerAppend,
            RuntimeGrant::ObjectStage,
            RuntimeGrant::ObjectPublish,
        ] {
            cx.require_grant(grant).map_err(AuthorityError::Grant)?;
        }
        let gate = Arc::clone(&self.retention_gate);
        let _guard = gate.lock().map_err(|_| DaemonError::LockPoisoned {
            component: "retention_gate",
        })?;
        if self.retention_reopen_required {
            return Err(invalid(
                "retention owner requires verified reopening before another release",
            ));
        }
        let preview = self.event_hold_release_preview(event, cx, tree)?;
        if approval != preview.approval_digest {
            return Err(invalid(
                "event hold release approval is stale or does not match the complete preview",
            ));
        }
        if preview.holds.is_empty() {
            return Ok(EventHoldReleaseReport {
                preview,
                released_holds: 0,
                receipt: None,
                retention_refresh_failure: None,
            });
        }
        let scope = format!("{EVENT_HOLD_SCOPE}{event}");
        let mut objects = Vec::with_capacity(preview.holds.len());
        let mut deltas = Vec::with_capacity(preview.holds.len());
        for entry in &preview.holds {
            require_retention(cx, tree, event, RuntimeGrant::RetentionCommit)?;
            let generation = entry
                .generation
                .checked_add(1)
                .ok_or_else(|| invalid("event hold generation is exhausted"))?;
            let bytes = ProjectionRecordPayload::EvidenceHold(EvidenceHoldPayload {
                hold_id: entry.hold_id.clone(),
                scope: scope.clone(),
                target_digest: entry.target_digest,
                active: false,
            })
            .encode_bytes()?;
            let payload_digest = ContentDigest::sha256(&bytes);
            let identity = ContentDigest::sha256(entry.hold_id.as_bytes());
            objects.push(OwnedPackObject::with_digest(
                PACK_KIND_METADATA,
                0,
                bytes,
                payload_digest,
            ));
            deltas.push(EvidenceDelta {
                delta_id: format!("delta:retention-hold:{}:{generation}", identity.to_text()),
                family: FAMILY_EVIDENCE_HOLD.to_owned(),
                object_id: hold_object_id(&entry.hold_id)?,
                prior_generation: Some(entry.generation),
                new_generation: generation,
                validity: entry.validity,
                plane: Plane::Authority,
                payload_digest,
                witness_digest: Some(entry.target_digest),
                operation_id: Some(fss_core::OperationId::parse(format!(
                    "op:event-hold-release:{}",
                    approval.to_text()
                ))?),
            });
        }
        // Acquire the bookkeeping lock before publication; no fallible generation update
        // remains after the receipt. Forwarded writers share the outer retention gate.
        let generation_store = Arc::clone(&self.object_generations);
        let mut generations = generation_store
            .lock()
            .map_err(|_| DaemonError::LockPoisoned {
                component: "object_generations",
            })?;
        for delta in &deltas {
            if generations.get(&delta.object_id).copied() != delta.prior_generation {
                return Err(invalid(
                    "event hold generation cache differs from canonical authority",
                ));
            }
        }
        require_retention(cx, tree, event, RuntimeGrant::RetentionCommit)?;
        if self.projection.try_snapshot_latest()?.anchor() != preview.head {
            return Err(invalid("canonical head changed before event hold release"));
        }
        let updated: Vec<_> = deltas
            .iter()
            .map(|delta| (delta.object_id.clone(), delta.new_generation))
            .collect();
        let proposal = CommitProposal {
            request_digest: approval,
            sensor_scope: "retention:event-hold-release".to_owned(),
            objects,
            deltas,
            batch_id_prefix: "event-hold-release".to_owned(),
        };
        let receipt = match self.combiner.submit_with_authority(cx, tree, proposal) {
            Ok(receipt) => receipt_from_coalesced(receipt),
            Err(error) => {
                if !retention_definitely_precommit(&error) {
                    self.retention_reopen_required = true;
                }
                // CommittedProjectionFailed retains its exact durable receipt inside
                // the typed error. Never convert that outcome into a precommit refusal.
                return Err(error.into());
            }
        };
        for (id, generation) in updated {
            generations.insert(id, generation);
        }
        drop(generations);
        let retention_refresh_failure = match self.refresh_hold_admission() {
            Ok(()) => None,
            Err(error) => {
                self.retention_reopen_required = true;
                Some(format!(
                    "{}: reopen storage to rebuild retention pins",
                    error.error_id()
                ))
            }
        };
        Ok(EventHoldReleaseReport {
            released_holds: preview.holds.len(),
            preview,
            receipt: Some(receipt),
            retention_refresh_failure,
        })
    }

    /// Caller holds the retention/publication gate throughout admission and optional commit.
    fn event_hold_release_preview(
        &self,
        event_id: &EventId,
        cx: &AuthorityCx,
        tree: &RegionTree,
    ) -> Result<EventHoldReleasePreview, DaemonError> {
        require_retention(cx, tree, event_id, RuntimeGrant::RetentionPrepare)?;
        let snapshot = self.projection.try_snapshot_latest()?;
        let anchor = snapshot.anchor();
        let head = snapshot
            .get_event(event_id)
            .ok_or_else(|| invalid("event hold release requires a current committed event"))?;
        if head.revision == 0 || head.revision > MAX_LINEAGE_DEPTH as u64 {
            return Err(invalid(
                "event hold release exceeds the event lineage bound",
            ));
        }
        let bytes = self.read_release_metadata(
            head.event_root,
            MAX_EVENT_BYTES,
            &PackReadBudget::new(MAX_EVENT_BYTES),
        )?;
        let event = EventHypothesis::from_revision_bytes(&bytes)
            .map_err(|_| invalid("event hold release has invalid retained event metadata"))?;
        if event.event_id != *event_id
            || event.revision != head.revision
            || event.revision_digest() != head.event_root
            || event.state != head.state
        {
            return Err(invalid(
                "event hold release projection differs from the retained revision",
            ));
        }
        if !event.state.is_terminal() {
            return Err(invalid(
                "event hold release requires Resolved or Rejected; unresolved events remain pinned",
            ));
        }
        let receipt = match self.admit_event_revision(&event, &head.sensor_ids, cx, tree)? {
            EventAdmission::AlreadyCommitted(receipt) => receipt,
            EventAdmission::Append { .. } => {
                return Err(invalid(
                    "event hold release lacks canonical event publication",
                ));
            }
        };
        if receipt.commit_sequence != head.committed_sequence {
            return Err(invalid(
                "event hold release event receipt differs from the current projection",
            ));
        }

        let scope = format!("{EVENT_HOLD_SCOPE}{event_id}");
        let mut projected = BTreeMap::new();
        for (ordinal, hold) in snapshot.holds().enumerate() {
            require_retention(cx, tree, event_id, RuntimeGrant::RetentionPrepare)?;
            if ordinal >= MAX_HOLD_SCAN_ROWS {
                return Err(invalid(
                    "event hold release exceeds the bounded hold inventory",
                ));
            }
            if hold.scope == scope {
                if projected.len() >= MAX_RELEASE_HOLDS {
                    return Err(invalid(
                        "event hold release exceeds its atomic incident pin bound",
                    ));
                }
                if hold.hold_id.len() > 256 || hold.hold_id.is_empty() {
                    return Err(invalid("event hold release has an invalid hold identity"));
                }
                projected.insert(hold.hold_id.clone(), hold.clone());
            }
        }
        let mut event_sequences = BTreeSet::new();
        for revision in 1..=head.revision {
            let row = snapshot
                .get_event_revision(event_id, revision)
                .ok_or_else(|| invalid("event hold release has incomplete event history"))?;
            event_sequences.insert(row.committed_sequence);
        }
        let mut sequences = event_sequences.clone();
        sequences.extend(projected.values().map(|hold| hold.committed_sequence));
        let sequences: Vec<_> = sequences.into_iter().collect();
        let mut proof_budget = ReceiptProofBudget {
            max_epochs: MAX_LINEAGE_DEPTH as u64 * 16,
            max_records: 262_144,
            max_bytes: 256 * 1024 * 1024,
        };
        let original_budget = proof_budget;
        let mut publication: Option<PublishedCanonicalBatchSet> = None;
        // Event revisions and later hold updates can exceed one 256-batch selection.
        // At most two selections share one decreasing total proof allowance and one head.
        for selected in sequences.chunks(MAX_RECEIPT_BATCH_SELECTION) {
            require_retention(cx, tree, event_id, RuntimeGrant::RetentionPrepare)?;
            let next = self
                .combiner
                .verified_batches_at(selected, proof_budget)?
                .ok_or_else(|| {
                    invalid("event hold closure has no complete canonical publication proof")
                })?;
            if next.anchor != anchor {
                return Err(invalid(
                    "event hold release changed canonical head during verification",
                ));
            }
            proof_budget.max_epochs = proof_budget
                .max_epochs
                .checked_sub(next.selection.usage.epochs_scanned)
                .ok_or_else(|| invalid("event hold proof exceeded its epoch allowance"))?;
            proof_budget.max_records = proof_budget
                .max_records
                .checked_sub(next.selection.usage.records_verified)
                .ok_or_else(|| invalid("event hold proof exceeded its record allowance"))?;
            proof_budget.max_bytes = proof_budget
                .max_bytes
                .checked_sub(next.selection.usage.bytes_read)
                .ok_or_else(|| invalid("event hold proof exceeded its byte allowance"))?;
            if let Some(combined) = publication.as_mut() {
                for (object, revision) in next.current_revisions {
                    if combined
                        .current_revisions
                        .get(&object)
                        .is_some_and(|prior| prior != &revision)
                    {
                        return Err(invalid(
                            "event hold canonical revisions changed between proof selections",
                        ));
                    }
                    combined.current_revisions.insert(object, revision);
                }
                combined.selection.batches.extend(next.selection.batches);
            } else {
                publication = Some(next);
            }
        }
        let mut publication =
            publication.ok_or_else(|| invalid("event hold release has no canonical selection"))?;
        publication.selection.usage.epochs_scanned =
            original_budget.max_epochs - proof_budget.max_epochs;
        publication.selection.usage.records_verified =
            original_budget.max_records - proof_budget.max_records;
        publication.selection.usage.bytes_read = original_budget.max_bytes - proof_budget.max_bytes;
        let budget = PackReadBudget::new(MAX_HOLD_READ_BYTES);
        let mut native_pins = BTreeMap::new();
        let mut examined = 0_usize;
        // Original event batches establish the complete native pin set. Merely trusting
        // currently projected active rows would miss an omitted or retargeted pin.
        for (batch, receipt) in &publication.selection.batches {
            if !event_sequences.contains(&receipt.sequence) {
                continue;
            }
            for delta in &batch.deltas {
                require_retention(cx, tree, event_id, RuntimeGrant::RetentionPrepare)?;
                examined = examined
                    .checked_add(1)
                    .filter(|count| *count <= MAX_HOLD_HISTORY_DELTAS)
                    .ok_or_else(|| {
                        invalid("event hold release exceeds its canonical delta scan bound")
                    })?;
                if delta.family != FAMILY_EVIDENCE_HOLD {
                    continue;
                }
                let payload = self.read_release_hold(delta.payload_digest, &budget)?;
                if payload.scope != scope {
                    continue;
                }
                if !payload.active
                    || delta.plane != Plane::Authority
                    || delta.witness_digest != Some(payload.target_digest)
                    || delta.object_id != hold_object_id(&payload.hold_id)?
                    || payload.hold_id != native_hold_id(event_id, payload.target_digest)
                    || delta.operation_id.is_some()
                {
                    return Err(invalid(
                        "incident pin was not published by the canonical event owner",
                    ));
                }
                if !native_pins.contains_key(&payload.hold_id)
                    && native_pins.len() >= MAX_RELEASE_HOLDS
                {
                    return Err(invalid(
                        "event hold release exceeds its atomic incident pin bound",
                    ));
                }
                if !native_pins.contains_key(&payload.hold_id)
                    && (delta.prior_generation.is_some() || delta.new_generation != 1)
                {
                    return Err(invalid(
                        "incident pin inherited a pre-existing hold identity",
                    ));
                }
                if let Some(previous) = native_pins.insert(
                    payload.hold_id,
                    (delta.object_id.clone(), payload.target_digest),
                ) && previous != (delta.object_id.clone(), payload.target_digest)
                {
                    return Err(invalid(
                        "incident pin identity names conflicting canonical targets",
                    ));
                }
            }
        }
        if native_pins.len() != projected.len() {
            return Err(invalid(
                "incident pin projection omits or invents canonical event holds",
            ));
        }
        let mut holds = Vec::with_capacity(native_pins.len());
        for (hold_id, (object_id, target)) in native_pins {
            require_retention(cx, tree, event_id, RuntimeGrant::RetentionPrepare)?;
            let row: &ProjectedHold = projected
                .get(&hold_id)
                .ok_or_else(|| invalid("canonical incident pin is missing from its projection"))?;
            let current = publication
                .current_revisions
                .get(&object_id)
                .ok_or_else(|| invalid("incident pin has no current canonical object"))?;
            let selected = publication
                .selection
                .batches
                .binary_search_by_key(&row.committed_sequence, |(_, receipt)| receipt.sequence)
                .map_err(|_| invalid("incident pin update has no canonical batch"))?;
            let batch = &publication.selection.batches[selected].0;
            let mut matches = batch
                .deltas
                .iter()
                .filter(|delta| delta.object_id == object_id);
            let delta = matches
                .next()
                .ok_or_else(|| invalid("incident pin update has no exact canonical delta"))?;
            if matches.next().is_some()
                || current != &ObjectRevision::from(delta)
                || delta.family != FAMILY_EVIDENCE_HOLD
                || delta.plane != Plane::Authority
                || delta.witness_digest != Some(target)
            {
                return Err(invalid(
                    "incident pin projection is not the current canonical generation",
                ));
            }
            let payload = self.read_release_hold(current.payload_digest, &budget)?;
            if payload.hold_id != hold_id
                || payload.scope != scope
                || payload.target_digest != target
                || row.target_digest != target
                || row.scope != scope
                || row.active != payload.active
            {
                return Err(invalid(
                    "incident pin projection differs from its retained canonical payload",
                ));
            }
            if payload.active {
                current
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| invalid("event hold generation is exhausted"))?;
                holds.push(EventHoldReleaseEntry {
                    hold_id,
                    target_digest: target,
                    generation: current.generation,
                    committed_sequence: row.committed_sequence,
                    validity: current.validity,
                });
            }
        }
        require_retention(cx, tree, event_id, RuntimeGrant::RetentionPrepare)?;
        if self.projection.try_snapshot_latest()?.anchor() != anchor {
            return Err(invalid(
                "event hold release changed canonical head during verification",
            ));
        }
        let root = std::path::absolute(&self.root_dir)
            .map_err(|error| DaemonError::io("scope_event_hold_release", error))?;
        let mut preview = EventHoldReleasePreview {
            deployment_id: self.site_id.clone(),
            deployment_root_digest: fss_ipc::deployment_root_digest(&root),
            contract_basis_digest: reference_contract_basis().basis_digest(),
            principal_id: tree.get(cx.region())?.authority.principal.clone(),
            event_id: event_id.clone(),
            event_revision: event.revision,
            event_digest: event.revision_digest(),
            state: event.state,
            head: anchor,
            holds,
            approval_digest: ContentDigest::sha256(b"uncomputed event hold release approval"),
        };
        preview.approval_digest = approval_digest(&preview)?;
        Ok(preview)
    }

    fn read_release_metadata(
        &self,
        digest: ContentDigest,
        maximum: u64,
        budget: &PackReadBudget,
    ) -> Result<Vec<u8>, DaemonError> {
        let location = self
            .pack_store
            .lookup(&digest)?
            .ok_or_else(|| invalid("event hold release metadata is unavailable"))?;
        if location.object_kind != PACK_KIND_METADATA || location.len > maximum {
            return Err(invalid(
                "event hold release metadata exceeds its kind or byte bound",
            ));
        }
        let bytes = self.pack_store.read_verified_with_budget(&digest, budget)?;
        if bytes.len() as u64 > maximum || ContentDigest::sha256(&bytes) != digest {
            return Err(invalid(
                "event hold release metadata failed content verification",
            ));
        }
        Ok(bytes)
    }

    fn read_release_hold(
        &self,
        digest: ContentDigest,
        budget: &PackReadBudget,
    ) -> Result<EvidenceHoldPayload, DaemonError> {
        let bytes = self.read_release_metadata(digest, MAX_HOLD_OBJECT_BYTES, budget)?;
        match ProjectionRecordPayload::decode_bytes(&bytes)? {
            ProjectionRecordPayload::EvidenceHold(hold) => Ok(hold),
            _ => Err(invalid(
                "event hold release metadata has the wrong canonical family",
            )),
        }
    }
}

fn require_retention(
    cx: &AuthorityCx,
    tree: &RegionTree,
    event: &EventId,
    grant: RuntimeGrant,
) -> Result<(), DaemonError> {
    if cx.is_cancel_requested(tree)? {
        return Err(CombinerError::Cancelled.into());
    }
    cx.require_grant_for(grant, event.as_str())
        .map_err(AuthorityError::Grant)?;
    Ok(())
}

fn hold_object_id(hold: &str) -> Result<ObjectId, DaemonError> {
    Ok(ObjectId::parse(format!(
        "obj:retention-hold:{}",
        ContentDigest::sha256(hold.as_bytes()).to_text()
    ))?)
}

fn native_hold_id(event: &EventId, target: ContentDigest) -> String {
    let key = ContentDigest::sha256(format!("{event}\0{}", target.to_text()).as_bytes());
    format!("hold:event-gop:{}", key.to_text())
}

fn approval_digest(preview: &EventHoldReleasePreview) -> Result<ContentDigest, DaemonError> {
    let mut enc = CanonicalEncoder::new();
    enc.text(APPROVAL_DOMAIN);
    enc.text(&preview.deployment_id);
    enc.digest(preview.deployment_root_digest);
    enc.digest(preview.contract_basis_digest);
    enc.text(&preview.principal_id);
    enc.text(preview.event_id.as_str());
    enc.u64(preview.event_revision);
    enc.digest(preview.event_digest);
    enc.tag(preview.state.to_u8());
    enc.u64(preview.head.commit_sequence);
    enc.digest(preview.head.authority_root);
    enc.digest(preview.head.history_root);
    enc.digest(preview.head.high_water_digest);
    enc.u64(preview.holds.len() as u64);
    for hold in &preview.holds {
        enc.text(&hold.hold_id);
        enc.digest(hold.target_digest);
        enc.u64(hold.generation);
        enc.u64(hold.committed_sequence);
        hold.validity.encode_canonical(&mut enc);
    }
    Ok(ContentDigest::sha256(&enc.finish_checked().map_err(
        |_| invalid("event hold release approval encoding is invalid"),
    )?))
}

fn invalid(detail: &'static str) -> DaemonError {
    DaemonError::InvalidConfig {
        detail: detail.to_owned(),
    }
}
