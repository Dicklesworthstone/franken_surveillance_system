#![forbid(unsafe_code)]
//! Read-only repair/effect obligations retained in the ordered authority ledger.
//!
//! Independent ledger and effect-journal prefixes have no implicit precedence. Exact
//! mirrors deduplicate; conflicting ownership or lifecycle facts require reconciliation.

use std::collections::BTreeMap;

use fss_core::{
    CanonicalDecode, ContentDigest, EvidenceDelta, EvidenceDeltaBatch, MAX_TERMINAL_PREDICATE_LEN,
    ObjectId, Obligation, ObligationId, ObligationState, Plane,
};
use fss_projection_store::{FAMILY_OBLIGATION, PROJECTION_PAYLOAD_MAGIC, ProjectionRecordPayload};

use super::types::{DeploymentReadError, corrupt};

/// A complete result is returned or the read is explicitly refused; open debt is never truncated.
const MAX_CANONICAL_OBLIGATIONS: usize = 16_384;
const MAX_CANONICAL_OBLIGATION_REVISIONS: usize = 65_536;
const MAX_OBLIGATION_PAYLOAD_BYTES: usize = 4_096;
const MAX_OBLIGATION_READ_BYTES: usize = 64 * 1024 * 1024;

pub(super) fn read_and_merge(
    batches: &[EvidenceDeltaBatch],
    journal_obligations: Vec<Obligation>,
    max_object_bytes: usize,
    mut read: impl FnMut(ContentDigest, usize) -> Result<Vec<u8>, DeploymentReadError>,
) -> Result<Vec<Obligation>, DeploymentReadError> {
    let mut latest: BTreeMap<&ObjectId, &EvidenceDelta> = BTreeMap::new();
    let mut revisions = Vec::new();
    for batch in batches {
        for delta in &batch.deltas {
            if delta.family == FAMILY_OBLIGATION {
                if delta.plane != Plane::Effect {
                    return Err(corrupt("canonical obligation is outside the effect plane"));
                }
                if let Some(previous) = latest.insert(&delta.object_id, delta)
                    && delta.new_generation <= previous.new_generation
                {
                    return Err(corrupt("canonical obligation generation did not advance"));
                }
                if latest.len() > MAX_CANONICAL_OBLIGATIONS {
                    return Err(DeploymentReadError::Unreadable {
                        reason: format!(
                            "complete canonical obligation inventory exceeds {MAX_CANONICAL_OBLIGATIONS} records"
                        ),
                    });
                }
                revisions.push(delta);
                if revisions.len() > MAX_CANONICAL_OBLIGATION_REVISIONS {
                    return Err(DeploymentReadError::Unreadable {
                        reason: format!(
                            "complete canonical obligation history exceeds {MAX_CANONICAL_OBLIGATION_REVISIONS} revisions"
                        ),
                    });
                }
            } else if latest.contains_key(&delta.object_id) {
                return Err(corrupt(
                    "canonical obligation owner changed its delta family",
                ));
            }
        }
    }

    let mut merged: BTreeMap<ObligationId, Obligation> = BTreeMap::new();
    for obligation in journal_obligations {
        merge_one(&mut merged, obligation)?;
    }
    let mut canonical_owners = BTreeMap::new();
    let mut canonical: BTreeMap<ObligationId, Obligation> = BTreeMap::new();
    let mut object_bindings: BTreeMap<&ObjectId, Obligation> = BTreeMap::new();
    let mut remaining = MAX_OBLIGATION_READ_BYTES;
    for delta in revisions {
        let object_id = &delta.object_id;
        let maximum = max_object_bytes
            .min(MAX_OBLIGATION_PAYLOAD_BYTES)
            .min(remaining);
        if maximum == 0 {
            return Err(DeploymentReadError::Unreadable {
                reason: "canonical obligation payload read budget exhausted".to_owned(),
            });
        }
        let bytes = read(delta.payload_digest, maximum)?;
        if bytes.len() > maximum {
            return Err(DeploymentReadError::Unreadable {
                reason: "canonical obligation payload exceeds the admitted read bound".to_owned(),
            });
        }
        remaining -= bytes.len();
        if ContentDigest::sha256(&bytes) != delta.payload_digest {
            return Err(corrupt("canonical obligation payload digest mismatch"));
        }
        let obligation = decode_obligation(&bytes)?;
        if delta
            .operation_id
            .as_ref()
            .is_some_and(|operation| operation != &obligation.operation_id)
        {
            return Err(corrupt(
                "canonical obligation operation differs from its ledger binding",
            ));
        }
        if let Some(previous) = canonical_owners.insert(obligation.obligation_id.clone(), object_id)
            && previous != object_id
        {
            return Err(corrupt(
                "multiple canonical objects claim the same obligation identity",
            ));
        }
        if let Some(previous) = object_bindings.get(object_id) {
            if previous.obligation_id != obligation.obligation_id
                || previous.operation_id != obligation.operation_id
                || previous.terminal_predicate != obligation.terminal_predicate
            {
                return Err(corrupt(
                    "canonical obligation identity or terminal predicate changed across generations",
                ));
            }
        } else {
            object_bindings.insert(object_id, obligation.clone());
        }
        if let Some(previous) = canonical.get(&obligation.obligation_id)
            && matches!(
                previous.state,
                ObligationState::Verified | ObligationState::Failed | ObligationState::Cancelled
            )
            && previous != &obligation
        {
            return Err(corrupt(
                "canonical obligation changed an already terminal state or proof",
            ));
        }
        canonical.insert(obligation.obligation_id.clone(), obligation);
    }
    for obligation in canonical.into_values() {
        merge_one(&mut merged, obligation)?;
    }
    Ok(merged.into_values().collect())
}

fn decode_obligation(bytes: &[u8]) -> Result<Obligation, DeploymentReadError> {
    let obligation = if bytes.starts_with(&PROJECTION_PAYLOAD_MAGIC) {
        match ProjectionRecordPayload::decode_bytes(bytes)
            .map_err(|error| corrupt(format!("canonical obligation projection payload: {error}")))?
        {
            ProjectionRecordPayload::Obligation(payload) => Obligation {
                obligation_id: payload.obligation_id,
                operation_id: payload.operation_id,
                terminal_predicate: payload.terminal_predicate,
                state: payload.state,
                proof_digest: payload.proof_digest,
            },
            _ => {
                return Err(corrupt(
                    "obligation delta contains another projection payload family",
                ));
            }
        }
    } else {
        Obligation::from_canonical_bytes(bytes)
            .map_err(|error| corrupt(format!("canonical obligation payload: {error}")))?
    };
    if obligation.terminal_predicate.is_empty()
        || obligation.terminal_predicate.len() > MAX_TERMINAL_PREDICATE_LEN
    {
        return Err(corrupt(
            "canonical obligation terminal predicate is outside schema bounds",
        ));
    }
    if matches!(
        obligation.state,
        ObligationState::Verified | ObligationState::Failed | ObligationState::Cancelled
    ) && obligation.proof_digest.is_none()
    {
        return Err(corrupt("terminal canonical obligation has no proof digest"));
    }
    if obligation.state == ObligationState::Pending && obligation.proof_digest.is_some() {
        return Err(corrupt(
            "pending canonical obligation incorrectly claims terminal proof",
        ));
    }
    Ok(obligation)
}

fn merge_one(
    merged: &mut BTreeMap<ObligationId, Obligation>,
    obligation: Obligation,
) -> Result<(), DeploymentReadError> {
    if let Some(previous) = merged.get(&obligation.obligation_id) {
        if previous != &obligation {
            return Err(corrupt(format!(
                "obligation {} conflicts across the requested committed histories",
                obligation.obligation_id,
            )));
        }
    } else {
        merged.insert(obligation.obligation_id.clone(), obligation);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
