#![forbid(unsafe_code)]
//! Complete observer verification with a compact lifecycle index and one rendered page.

use std::collections::{BTreeMap, BTreeSet};

use fss_core::{EvidenceDelta, EvidenceDeltaBatch, Plane};

use super::*;
use crate::agent_follow::snapshot_anchor_token;
use crate::retained_source::{ImmutableRetainedSource, RetainedSource};

#[allow(clippy::result_large_err)]
pub(super) fn query(
    root: &Path,
    request: &ReportCatalogRequest,
    limits: ReportCatalogLimits,
    cx: &ReplayCx,
    cancelled: &(impl Fn() -> bool + Sync),
) -> Result<DeploymentReportCatalogQuery, ReportCatalogError> {
    request.validate()?;
    limits.validate()?;
    if request.filter.family != Some(ReportCatalogFamily::ObserverEvent) {
        return Err(ReportCatalogError::InvalidRequest(
            "windowed history requires the exact observer_event family",
        ));
    }
    if request.max_entries as usize > limits.max_reports {
        return Err(ReportCatalogError::OverBudget);
    }
    if root != cx.root_dir() || request.principal.as_str() != cx.io_authority().principal() {
        return Err(ReportCatalogError::Unauthorized);
    }
    let admit = || {
        if cancelled() || cx.checkpoint("report_catalog:observer_window").is_err() {
            Err(ReportCatalogError::Cancelled)
        } else {
            Ok(())
        }
    };
    admit()?;
    let owner = ImmutableRetainedSource::open_cancellable(root, limits.read, cx, cancelled)
        .map_err(ReportCatalogError::Source)?;
    let anchor = snapshot_anchor_token(owner.snapshot());
    if request
        .expected_anchor
        .as_ref()
        .is_some_and(|pin| pin.as_str() != anchor)
    {
        return Err(ReportCatalogError::AnchorChanged);
    }
    let ledger = owner.ledger();
    if ledger.current().objects.len() > limits.max_objects
        || ledger.batches().len() > limits.max_objects
    {
        return Err(ReportCatalogError::OverBudget);
    }
    let expected_count = ledger
        .current()
        .objects
        .iter()
        .filter(|(id, revision)| {
            read::selected_family(&revision.family, id.as_str())
                == Some(ReportCatalogFamily::ObserverEvent)
        })
        .count();

    // These are borrowed canonical declarations, not rendered rows or cached payloads.
    // The complete authority scan is bounded independently of the one-page row allowance.
    let mut current = BTreeMap::<ContentDigest, (&EvidenceDeltaBatch, &EvidenceDelta)>::new();
    let mut withdrawn = BTreeSet::new();
    let mut examined = 0_usize;
    for batch in ledger.batches() {
        admit()?;
        examined = examined
            .checked_add(batch.deltas.len())
            .filter(|count| *count <= limits.max_objects)
            .ok_or(ReportCatalogError::OverBudget)?;
        let mut checked_batch = false;
        for delta in &batch.deltas {
            if read::selected_declaration(batch, delta) != Some(ReportCatalogFamily::ObserverEvent)
            {
                continue;
            }
            let revision = ledger
                .current()
                .objects
                .get(&delta.object_id)
                .ok_or(ReportCatalogError::InvalidRecord)?;
            if revision.family != delta.family || revision.generation != delta.new_generation {
                if observer::withdrawn_beat(&owner, batch, delta, revision) {
                    withdrawn.insert(&delta.object_id);
                }
                continue;
            }
            if withdrawn.contains(&delta.object_id) {
                continue;
            }
            // Coalesced observer batches can contain many records. Rehash the batch once,
            // rather than once per contained record, while preserving all legacy checks.
            if !checked_batch {
                if batch.batch_digest != batch.computed_digest()
                    || !batch.is_canonically_ordered()
                    || batch.new_anchor.site_lineage != owner.site_lineage()
                {
                    return Err(ReportCatalogError::InvalidRecord);
                }
                checked_batch = true;
            }
            if revision.payload_digest != delta.payload_digest
                || revision.validity != delta.validity
                || revision.plane != Plane::Cognition
                || delta.plane != Plane::Cognition
                || delta.prior_generation.is_some()
                || delta.new_generation != 1
                || delta.operation_id.is_some()
                || current
                    .insert(delta.payload_digest, (batch, delta))
                    .is_some()
            {
                return Err(ReportCatalogError::InvalidRecord);
            }
        }
    }
    if current.len() + withdrawn.len() != expected_count {
        return Err(ReportCatalogError::InvalidRecord);
    }

    let prefixes = observer::prefixes(&owner)?;
    let mut lifecycle = observer::LifecycleIndex::default();
    let mut matched = 0_usize;
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.agent_report_catalog.observer_window.index.v1");
    encoder.u64(current.len() as u64);
    let mut index_digest = ContentDigest::sha256(
        &encoder
            .finish_checked()
            .map_err(|_| ReportCatalogError::Contract)?,
    );
    for (digest, (batch, delta)) in &current {
        admit()?;
        let record = observer::read_record(&owner, batch, delta, &prefixes)?;
        lifecycle.observe(&record, batch.new_anchor.commit_sequence);
        if request
            .filter
            .matches_declaration(ReportCatalogFamily::ObserverEvent, delta.validity)
        {
            matched += 1;
        }
        // A chained commitment keeps the accumulator constant-size. Verified canonical
        // payload identities commit every metadata field, including all hidden invalidators.
        let mut encoder = CanonicalEncoder::new();
        encoder.text("fss.agent_report_catalog.observer_window.index-entry.v1");
        encoder.digest(index_digest);
        encoder.digest(*digest);
        encoder.digest(batch.batch_digest);
        encoder.u64(batch.new_anchor.commit_sequence);
        delta.validity.encode_canonical(&mut encoder);
        index_digest = ContentDigest::sha256(
            &encoder
                .finish_checked()
                .map_err(|_| ReportCatalogError::Contract)?,
        );
    }
    let mut encoder = CanonicalEncoder::new();
    encoder.text("fss.agent_report_catalog.observer_window.lifecycle.v1");
    encoder.digest(index_digest);
    lifecycle.encode_canonical(&mut encoder);
    let verified_index = ContentDigest::sha256(
        &encoder
            .finish_checked()
            .map_err(|_| ReportCatalogError::Contract)?,
    );
    let page = window_result::WindowPlan::new(
        owner.snapshot().clone(),
        request,
        &limits,
        verified_index,
        current.len(),
        matched,
        &admit,
    )?;
    let start = usize::try_from(page.position()).map_err(|_| ReportCatalogError::InvalidRecord)?;
    let mut rows = Vec::with_capacity(page.row_count());
    for (batch, delta) in current
        .values()
        .filter(|(_, delta)| {
            request
                .filter
                .matches_declaration(ReportCatalogFamily::ObserverEvent, delta.validity)
        })
        .skip(start)
        .take(page.row_count())
    {
        admit()?;
        let mut row = observer::read(&owner, batch, delta, &prefixes)?;
        lifecycle.mark(&mut row);
        rows.push(row);
    }
    let mut result = page.finish(rows)?;
    result.withdrawn_beats = withdrawn.len();
    admit()?;
    owner.revalidate().map_err(ReportCatalogError::Source)?;
    // Final authority observation remains the last callback/I/O boundary, as in the
    // complete-index read. A failed scan or revalidation never yields a partial empty page.
    result.read_usage = owner.usage();
    Ok(result)
}
