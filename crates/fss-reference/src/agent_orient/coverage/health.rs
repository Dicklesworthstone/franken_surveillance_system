#![forbid(unsafe_code)]
//! Source-exact conservative withdrawal of historical absence witnesses.
//!
//! The input inventory was read from one verified committed prefix by historical_health.
//! Diagnostics do not confer coverage authority or diagnose a physical failure. They can only
//! withhold a conflicting negative claim; all existing independent coverage owners remain intact.

use std::collections::BTreeMap;

use fss_core::{
    ContentDigest, ContractError, EvidenceDeltaBatch, LedgerAnchor, ObjectRevision, Plane, SensorId,
};

use super::{CoverageRecord, RetainedCoverage, ZoneWitness};
use crate::agent_orient::reader::Reader;
use crate::agent_orient::types::corrupt;
use crate::agent_orient::{
    DeploymentReadError, HistoricalHealthMetadata, RetainedHistoricalHealth,
};
use crate::ingest::historical_health::HistoricalHealthRecord;
use crate::ingest::sensor_health::HealthFinding;

/// Hard ceilings across one complete orientation. Exhaustion refuses the projection; it never
/// silently drops a contradictory diagnostic or treats unchecked evidence as covered.
const MAX_CONFLICTS: usize = 4_096;
const MAX_HEALTH_CHECKS: usize = 524_288;
/// Aggregate history comparisons for reconstructing every coverage record's privacy binding.
/// The ledger byte ceiling alone does not bound repeated scans over the same history.
const MAX_PRIVACY_CHECKS: usize = 1_048_576;

fn charge(checks: &mut usize, count: usize) -> Result<(), ContractError> {
    *checks = checks.saturating_add(count);
    if *checks > MAX_PRIVACY_CHECKS {
        return Err(ContractError::CountBoundExceeded);
    }
    Ok(())
}

/// One retained witness withheld by a diagnostic over the same source and interpretation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CoverageHealthConflict {
    /// Payload identity of the original unchanged coverage record.
    pub coverage_record: ContentDigest,
    /// Original witness excluded from this projection's coverage and silence certificates.
    pub witness: ContentDigest,
    /// Immutable diagnostic receipt whose exact finding caused the exclusion.
    pub diagnostic: ContentDigest,
    /// Verified committed source-closed diagnostic provenance root.
    pub provenance_root: ContentDigest,
    /// Historical heuristic finding, never a physical-health verdict.
    pub finding: HealthFinding,
    /// First threshold-satisfied source segment recorded by the native screen.
    pub finding_first_segment: u64,
    /// Last threshold-satisfied source segment recorded by the native screen.
    pub finding_last_segment: u64,
    /// First overlapping source segment withheld conservatively within the requested scan.
    pub first_segment: u64,
    /// Last overlapping source segment withheld conservatively within the requested scan.
    pub last_segment: u64,
}

impl CoverageHealthConflict {
    pub(in crate::agent_orient) fn describe(&self, label: &str) -> String {
        format!(
            "{label}: witness {} from coverage record {} is withheld over source segments \
             {}..{} by historical sensor-health diagnostic {} (provenance root {}): {} \
             threshold findings at segments {}..{}. The conservative withholding scope is \
             the diagnostic's finite requested scan, including threshold latency, not an \
             inferred physical outage or present health condition. An independent unaffected \
             witness may still establish coverage.",
            self.witness,
            self.coverage_record,
            self.first_segment,
            self.last_segment,
            self.diagnostic,
            self.provenance_root,
            self.finding.as_str(),
            self.finding_first_segment,
            self.finding_last_segment,
        )
    }
}

/// Resolve the privacy owner at the exact coverage-analysis anchor. A newer privacy policy must
/// never be substituted for the one that produced the retained negative evidence.
pub(in crate::agent_orient) fn privacy_at_basis(
    record: &CoverageRecord,
    batches: &[EvidenceDeltaBatch],
    checks: &mut usize,
    migrated: bool,
    reader: &Reader<'_>,
) -> Result<Option<(ContentDigest, u64)>, DeploymentReadError> {
    let invalid = |error| {
        corrupt(format!(
            "coverage record {} privacy basis: {error}",
            record.digest()
        ))
    };
    let admit = || {
        reader
            .admit()
            .map_err(|_| corrupt("retained read authority cancelled"))
    };
    admit()?;
    // Charge the entire possible anchor search before examining it, then every prefix delta
    // below. The caller shares this counter across all retained coverage records.
    charge(checks, batches.len()).map_err(invalid)?;
    let prefix_len = usize::try_from(record.basis.commit_sequence)
        .map_err(|_| invalid(ContractError::StaleAnchor))?;
    let prefix = batches
        .get(..prefix_len)
        .ok_or_else(|| invalid(ContractError::StaleAnchor))?;
    let head = prefix
        .last()
        .map(|b| &b.new_anchor)
        .or_else(|| batches.first().map(|b| &b.basis_anchor))
        .ok_or_else(|| invalid(ContractError::StaleAnchor))?;
    let mut legacy = migrated.then(BTreeMap::new);
    if !migrated && head != &record.basis {
        return Err(invalid(ContractError::StaleAnchor));
    }
    let sensor = SensorId::parse(&record.sensor_id).map_err(invalid)?;
    let object = crate::ingest::privacy_mask::mask_object_id(&sensor).map_err(invalid)?;
    let mut generation = None;
    let mut policy = None;
    for delta in prefix.iter().flat_map(|batch| &batch.deltas) {
        admit()?;
        charge(checks, 1).map_err(invalid)?;
        if let Some(objects) = &mut legacy {
            charge(checks, 1).map_err(invalid)?;
            objects.insert(delta.object_id.clone(), ObjectRevision::from(delta));
        }
        if delta.object_id != object {
            continue;
        }
        let expected = generation
            .unwrap_or(0_u64)
            .checked_add(1)
            .ok_or_else(|| invalid(ContractError::GenerationConflict))?;
        if delta.family != crate::reference_deployment::FAMILY_PRIVACY_MASK_POLICY
            || delta.plane != Plane::Authority
            || delta.prior_generation != generation
            || delta.new_generation != expected
        {
            return Err(invalid(ContractError::GenerationConflict));
        }
        generation = Some(expected);
        policy = Some((delta.payload_digest, expected));
    }
    if let Some(objects) = legacy {
        charge(checks, objects.len()).map_err(invalid)?;
        admit()?;
        let original = LedgerAnchor {
            state_root: fss_core::reference_state_root(&objects),
            ..head.clone()
        };
        admit()?;
        if original != record.basis {
            return Err(invalid(ContractError::StaleAnchor));
        }
    }
    Ok(policy)
}

// Orientation and graph projections compare the same historical custody and privacy basis.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Source<'a> {
    import: ContentDigest,
    root: ContentDigest,
    sensor: &'a str,
    policy: Option<ContentDigest>,
    generation: Option<u64>,
}

impl<'a> Source<'a> {
    fn diagnostic(record: &'a HistoricalHealthRecord) -> Self {
        Self {
            import: record.import_identity(),
            root: record.import_root(),
            sensor: record.sensor_id().as_str(),
            policy: record.privacy_policy_digest(),
            generation: record.privacy_generation(),
        }
    }

    fn coverage(coverage: &'a RetainedCoverage) -> Self {
        Self {
            import: coverage.record.import_identity,
            root: coverage.record.import_root,
            sensor: &coverage.record.sensor_id,
            policy: coverage.privacy_policy_digest,
            generation: coverage.privacy_generation,
        }
    }
}

fn scan_range(record: &HistoricalHealthRecord) -> Result<(u64, u64), ContractError> {
    let start = record.first_segment() as u64;
    let size = record
        .segment_count()
        .checked_sub(1)
        .ok_or(ContractError::InvalidIdentifier)?;
    let end = start
        .checked_add(size as u64)
        .ok_or(ContractError::InvalidIdentifier)?;
    Ok((start, end))
}

fn validate_inventory(retained: &[RetainedHistoricalHealth]) -> Result<(), ContractError> {
    if retained.len() > crate::agent_orient::MAX_HISTORICAL_HEALTH_RECORDS {
        return Err(ContractError::CountBoundExceeded);
    }
    // Public snapshot values cannot accidentally mismatch a decoded header and its stated
    // digest. Ledger membership and custody remain the read_inventory owner's responsibility.
    for item in retained {
        if let HistoricalHealthMetadata::Retained { record, .. } = &item.metadata
            && item.receipt_digest != record.digest()
        {
            return Err(ContractError::DigestMismatch);
        }
    }
    Ok(())
}

/// None withholds a withdrawn calibration. An empty slice has no diagnostic conflicts.
/// The intervals are sorted and disjoint, so a witness needs one bounded lookup.
#[derive(Clone, Copy)]
pub(crate) struct WitnessSelection<'a>(Option<&'a [(u64, u64)]>);

impl WitnessSelection<'_> {
    #[cfg(test)]
    pub(crate) const ALL: Self = Self(Some(&[]));

    pub(crate) fn allows(self, witness: &ZoneWitness) -> bool {
        self.0.is_some_and(|ranges| {
            let index = ranges.partition_point(|&(_, last)| last < witness.first_segment);
            ranges
                .get(index)
                .is_none_or(|&(first, _)| witness.last_segment < first)
        })
    }

    pub(crate) fn count(self, witnesses: &[ZoneWitness]) -> usize {
        match self.0 {
            None => 0,
            Some([]) => witnesses.len(),
            Some(_) => witnesses
                .iter()
                .filter(|witness| self.allows(witness))
                .count(),
        }
    }
}

/// At most one finite scan per diagnostic. Graph projections require an eligibility
/// decision without materializing a conflict receipt per witness.
pub(crate) struct HealthWithdrawals<'a>(BTreeMap<Source<'a>, Vec<(u64, u64)>>);

impl<'a> HealthWithdrawals<'a> {
    pub(crate) fn new(retained: &'a [RetainedHistoricalHealth]) -> Result<Self, ContractError> {
        validate_inventory(retained)?;
        let mut scans = BTreeMap::<_, Vec<_>>::new();
        for item in retained {
            if let HistoricalHealthMetadata::Retained { record, .. } = &item.metadata
                && !record.summary().findings().is_empty()
            {
                scans
                    .entry(Source::diagnostic(record))
                    .or_default()
                    .push(scan_range(record)?);
            }
        }
        for ranges in scans.values_mut() {
            ranges.sort_unstable();
            ranges.dedup_by(|later, earlier| {
                if later.0 <= earlier.1 {
                    earlier.1 = earlier.1.max(later.1);
                    true
                } else {
                    false
                }
            });
        }
        Ok(Self(scans))
    }

    pub(crate) fn selection<'b>(&'b self, coverage: &'b RetainedCoverage) -> WitnessSelection<'b> {
        WitnessSelection(coverage.supports_coverage_decisions().then(|| {
            self.0
                .get(&Source::coverage(coverage))
                .map_or(&[][..], Vec::as_slice)
        }))
    }
}

pub(super) struct HealthGuard<'a> {
    retained: &'a [RetainedHistoricalHealth],
    checks: usize,
    conflicts: usize,
}

impl<'a> HealthGuard<'a> {
    pub(super) fn new(retained: &'a [RetainedHistoricalHealth]) -> Result<Self, ContractError> {
        validate_inventory(retained)?;
        Ok(Self {
            retained,
            checks: 0,
            conflicts: 0,
        })
    }

    pub(super) fn conflicts(
        &mut self,
        coverage: &RetainedCoverage,
        witness: &ZoneWitness,
    ) -> Result<Vec<CoverageHealthConflict>, ContractError> {
        let mut conflicts = Vec::new();
        for item in self.retained {
            self.checks += 1;
            if self.checks > MAX_HEALTH_CHECKS {
                return Err(ContractError::CountBoundExceeded);
            }
            let HistoricalHealthMetadata::Retained {
                record,
                provenance_root,
                ..
            } = &item.metadata
            else {
                // Deleted metadata supplies no source identity or invented finding. Import
                // deletion independently removes its dependent coverage through closure.
                continue;
            };
            if Source::diagnostic(record) != Source::coverage(coverage) {
                continue;
            }
            let (start, end) = scan_range(record)?;
            let first_segment = start.max(witness.first_segment);
            let last_segment = end.min(witness.last_segment);
            if first_segment > last_segment {
                continue;
            }
            for finding in record.summary().findings() {
                self.checks += 1;
                if self.checks > MAX_HEALTH_CHECKS || self.conflicts >= MAX_CONFLICTS {
                    return Err(ContractError::CountBoundExceeded);
                }
                self.conflicts += 1;
                conflicts.push(CoverageHealthConflict {
                    coverage_record: coverage.payload_digest,
                    witness: witness.witness.witness_digest(),
                    diagnostic: item.receipt_digest,
                    provenance_root: *provenance_root,
                    finding: finding.finding,
                    finding_first_segment: finding.first_segment,
                    finding_last_segment: finding.last_segment,
                    first_segment,
                    last_segment,
                });
            }
        }
        Ok(conflicts)
    }
}
