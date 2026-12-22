#![forbid(unsafe_code)]
//! Unified certified-absence and world-envelope bridge for the deployed agent read path (`RC-74`).
//!
//! Connects live `agent_orient` (`CoverageAssessment`, `WorldEnvelope`, `ActionAffordance`,
//! `KnowledgeCell`) directly to the canonical `FSS-243` ([`WorldEnvelopeBuilder`]) and `FSS-244`
//! ([`CertifiedAbsenceObject`]) reference contracts so there is a single source of truth on the
//! deployed read path and `certifiedAbsences` is never a hardcoded empty array.

use std::collections::BTreeSet;

use fss_core::{
    ActionAffordance, Completeness, ContentDigest, ContractBasis, ContractError,
    CoverageContinuity, CoverageStopReason, CoverageWitness, KnowledgeCell, LedgerAnchor,
    PrincipalId, WorldEnvelope,
};

use super::coverage::{CoverageAssessment, ZoneAssessment, ZoneCoverageState};
use super::types::{CAPABILITY_SITUATION_READ, OrientError};
use crate::certified_absence::{
    AbsenceAuthorizationWitness, AbsenceCompleteness, AbsenceContinuityWitness,
    AbsenceCoverageWitnessRef, AbsenceDomainSpec, AbsenceExclusionKind, AbsenceExclusionRecord,
    AbsenceInvalidationWitness, AbsenceModelFloorWitness, AbsenceValidityWindow,
    CertifiedAbsenceInput, CertifiedAbsenceObject, MAX_ABSENCE_COVERAGE_WITNESSES,
};
use crate::world_envelope_builder::{
    BuiltWorldEnvelope, WorldCandidate, WorldEnvelopeBuilder, WorldEnvelopeBuilderError,
};

/// Predicate for recorded file-coverage absence claims.
pub const PREDICATE_RECORDED_ZONE_ABSENCE: &str =
    "no_unaccounted_zone_entry_in_recorded_capture_window";
/// Predicate for retained live/virtual source-delivery absence claims.
pub const PREDICATE_SOURCE_DOMAIN_ABSENCE: &str =
    "no_unrecorded_source_delivery_gap_in_declared_domain";
/// Predicate for daemon transport health samples (never certifies physical absence).
pub const PREDICATE_TRANSPORT_HEALTH_ONLY: &str =
    "transport_health_sample_only_no_physical_absence_proof";
/// Predicate for event-only zones lacking any coverage witness.
pub const PREDICATE_UNOBSERVED_EVENT_ZONE: &str = "unobserved_event_zone_no_coverage_witness";

fn short_hex(digest: ContentDigest) -> String {
    let text = digest.to_text();
    text.split_once(':')
        .map_or(text.clone(), |(_, hex)| hex.chars().take(16).collect())
}

fn zone_absence_id(zone: &ZoneAssessment) -> String {
    let digest = ContentDigest::sha256(zone.claim_id().as_bytes());
    format!("absence:cov:{}", short_hex(digest))
}

fn zone_predicate(zone: &ZoneAssessment) -> &'static str {
    if zone.scope.starts_with("daemon-zone:") {
        PREDICATE_TRANSPORT_HEALTH_ONLY
    } else if zone.scope.starts_with("source-domain:") {
        PREDICATE_SOURCE_DOMAIN_ABSENCE
    } else if zone.scope.starts_with("event-zone:") {
        PREDICATE_UNOBSERVED_EVENT_ZONE
    } else {
        PREDICATE_RECORDED_ZONE_ABSENCE
    }
}

// CaptureInterval is closed. The absence witness has an unsigned, exclusive end.
fn absence_interval(window: fss_core::CaptureInterval) -> Result<(u64, u64), ContractError> {
    if window.latest < window.earliest {
        return Err(ContractError::InvertedTimeInterval);
    }
    let start = u64::try_from(window.earliest.0).map_err(|_| ContractError::ArithmeticOverflow)?;
    let end = u64::try_from(window.latest.checked_add_ns(1)?.0)
        .map_err(|_| ContractError::ArithmeticOverflow)?;
    Ok((start, end))
}

// The absence contract reserves zero. Saturation would alias the last two epochs.
fn witness_epoch(epoch: u64) -> Result<u64, ContractError> {
    epoch
        .checked_add(1)
        .ok_or(ContractError::ArithmeticOverflow)
}

fn envelope_error(error: WorldEnvelopeBuilderError) -> OrientError {
    use WorldEnvelopeBuilderError as Error;
    match error {
        Error::Contract(cause) => cause,
        Error::InvalidIdentifier(_) | Error::DuplicateWorldId(_) => {
            ContractError::InvalidIdentifier
        }
        Error::ProtectedResidualBudgetExceeded { .. } => ContractError::CountBoundExceeded,
        Error::CoverageWitnessAnchorMismatch { .. } | Error::EnvelopeDigestStale { .. } => {
            ContractError::StaleAnchor
        }
        Error::Durable(_) => ContractError::EvidenceRelationMismatch,
        Error::UnprotectedAdversarialResidual(_) | Error::ActionUnsafeInRetainedWorlds { .. } => {
            ContractError::ReconciliationRequired
        }
    }
    .into()
}

/// Evaluates every assessed zone through the single canonical [`CertifiedAbsenceObject::evaluate`]
/// contract (`FSS-244`).
///
/// - When `coverage` is `None` (no retained coverage records exist), returns an empty vector so
///   zero unsupported negative propositions are invented.
/// - Daemon transport health samples (`daemon-zone:*`) and event-only zones (`event-zone:*`)
///   always evaluate to [`AbsenceCompleteness::Uncertified`]; healthy transport never certifies
///   physical absence.
/// - Covered frustum-only zones (`occlusion_unknown`) evaluate to
///   [`AbsenceCompleteness::BoundedComplete`] with an explicit occlusion exclusion record so
///   untested occlusion is never laundered into `certified_complete`.
/// - Stale, unobservable, health-conflicted, or calibration-withdrawn zones deterministically
///   evaluate to [`AbsenceCompleteness::Uncertified`] with typed refusal reasons.
pub fn derive_certified_absences(
    anchor: &LedgerAnchor,
    basis: &ContractBasis,
    principal: &PrincipalId,
    coverage: Option<&CoverageAssessment>,
    eval_now_ns: i128,
) -> Result<Vec<CertifiedAbsenceObject>, OrientError> {
    let Some(assessment) = coverage else {
        return Ok(Vec::new());
    };
    let eval_now_ns = u64::try_from(eval_now_ns).map_err(|_| ContractError::ArithmeticOverflow)?;
    let mut absences = Vec::with_capacity(assessment.zones.len());
    // Order-preserving injective shift (`epoch + 1 >= 1`) so genesis epoch 0 validates when
    // witness and anchor match, while any epoch drift (including 0 -> 1) fails closed.
    let expected_policy_epoch = witness_epoch(anchor.policy_epoch)?;
    let expected_privacy_epoch = witness_epoch(anchor.privacy_epoch)?;

    for zone in &assessment.zones {
        let is_daemon_zone = zone.scope.starts_with("daemon-zone:");
        let is_source_domain = zone.scope.starts_with("source-domain:");
        let is_event_only = zone.scope.starts_with("event-zone:");

        let predicate = zone_predicate(zone);
        let domain = zone.label();
        let (interval_start_ns, interval_end_ns) = match zone.window {
            Some(window) => absence_interval(window)?,
            None => (0, eval_now_ns.max(1)),
        };

        let sensor_token = if let Some(sensor) = &zone.sensor_id {
            sensor.clone()
        } else if is_source_domain {
            format!("source-domain:{}", zone.zone_id)
        } else {
            "unattributed-sensor".to_owned()
        };
        let required_sensor_ids = BTreeSet::from([sensor_token.clone()]);

        let zone_anchor = zone.basis.as_ref().unwrap_or(anchor);
        let zone_policy_epoch = witness_epoch(zone_anchor.policy_epoch)?;
        let zone_privacy_epoch = witness_epoch(zone_anchor.privacy_epoch)?;

        let is_certifiably_covered = zone.state == ZoneCoverageState::Covered
            && !is_daemon_zone
            && !is_event_only
            && !zone.witnesses.is_empty()
            && (zone.sensor_id.is_some() || is_source_domain);

        let authorized_domain = BTreeSet::from([domain.clone(), sensor_token.clone()]);
        let observed_domain = if is_certifiably_covered {
            authorized_domain.clone()
        } else {
            BTreeSet::new()
        };

        let mut excluded_domain = BTreeSet::new();
        if is_daemon_zone {
            excluded_domain.insert("transport_health_only".to_owned());
        } else if !is_certifiably_covered {
            if zone.gaps.is_empty() {
                excluded_domain.insert(format!("coverage_{}", zone.state.as_str()));
            } else {
                for (idx, _) in zone.gaps.iter().enumerate().take(16) {
                    excluded_domain.insert(format!("gap:{idx}"));
                }
            }
        }

        let observed_generation =
            if zone.state == ZoneCoverageState::Stale || !is_certifiably_covered {
                0
            } else {
                expected_policy_epoch
            };

        let coverage_witnesses = if is_certifiably_covered {
            zone.witnesses
                .iter()
                .take(MAX_ABSENCE_COVERAGE_WITNESSES)
                .map(|witness_digest| CoverageWitness {
                    anchor: anchor.clone(),
                    authorized_domain: authorized_domain.clone(),
                    observed_domain: observed_domain.clone(),
                    excluded_domain: BTreeSet::new(),
                    continuity: CoverageContinuity::Continuous,
                    completeness: Completeness::Complete,
                    negative_predicate: format!("{predicate}@{}", short_hex(*witness_digest)),
                    stop_reason: CoverageStopReason::Complete,
                    authorized_generation: expected_policy_epoch,
                    observed_generation,
                })
                .collect()
        } else {
            vec![CoverageWitness {
                anchor: anchor.clone(),
                authorized_domain: authorized_domain.clone(),
                observed_domain,
                excluded_domain,
                continuity: if zone.state == ZoneCoverageState::Stale {
                    CoverageContinuity::Gapped
                } else {
                    CoverageContinuity::Unknown
                },
                completeness: Completeness::Unknown,
                negative_predicate: predicate.to_owned(),
                stop_reason: if zone.state == ZoneCoverageState::Stale {
                    CoverageStopReason::BudgetExhausted
                } else {
                    CoverageStopReason::Error
                },
                authorized_generation: expected_policy_epoch,
                observed_generation,
            }]
        };

        let (model_generation_id, calibration_generation_id, model_available) =
            if is_daemon_zone || is_event_only {
                (
                    "model:unassigned-transport-only".to_owned(),
                    "cal:unassigned-transport-only".to_owned(),
                    false,
                )
            } else if let Some(pipe_gen) = zone.pipeline_generation {
                let cal_id = zone.pose_provenance.as_ref().map_or_else(
                    || format!("cal:pipe:{}", short_hex(pipe_gen)),
                    |pose| {
                        format!(
                            "cal:pose:{}",
                            short_hex(ContentDigest::sha256(pose.summary().as_bytes()))
                        )
                    },
                );
                (format!("pipe:{}", short_hex(pipe_gen)), cal_id, true)
            } else if is_source_domain && !zone.witnesses.is_empty() {
                let tag = short_hex(zone.witnesses[0]);
                (
                    format!("source-delivery:{tag}"),
                    format!("source-delivery-cal:{tag}"),
                    true,
                )
            } else {
                (
                    "model:unassigned".to_owned(),
                    "cal:unassigned".to_owned(),
                    false,
                )
            };

        let mut exclusions = Vec::new();
        if zone.frustum_only() {
            exclusions.push(AbsenceExclusionRecord {
                exclusion_id: format!(
                    "excl:frustum-only:{}",
                    short_hex(ContentDigest::sha256(zone.claim_id().as_bytes()))
                ),
                kind: AbsenceExclusionKind::Occlusion,
                affected_domain: domain.clone(),
                interval_start_ns,
                interval_end_ns,
                material_to_predicate: false,
            });
        }
        if is_daemon_zone {
            exclusions.push(AbsenceExclusionRecord {
                exclusion_id: format!(
                    "excl:transport-only:{}",
                    short_hex(ContentDigest::sha256(zone.claim_id().as_bytes()))
                ),
                kind: AbsenceExclusionKind::SensorOutage,
                affected_domain: domain.clone(),
                interval_start_ns,
                interval_end_ns,
                material_to_predicate: true,
            });
        }
        if let Some(native_ex) = zone.native_exclusion {
            let (ex_start, ex_end) = absence_interval(native_ex.window)?;
            exclusions.push(AbsenceExclusionRecord {
                exclusion_id: format!("excl:native-health:{}", short_hex(native_ex.payload_digest)),
                kind: AbsenceExclusionKind::SensorOutage,
                affected_domain: domain.clone(),
                interval_start_ns: ex_start,
                interval_end_ns: ex_end,
                material_to_predicate: true,
            });
        }
        for conflict in &zone.health_conflicts {
            exclusions.push(AbsenceExclusionRecord {
                exclusion_id: format!("excl:health:{}", short_hex(conflict.diagnostic)),
                kind: AbsenceExclusionKind::LightingDegradation,
                affected_domain: domain.clone(),
                interval_start_ns,
                interval_end_ns,
                material_to_predicate: zone.state != ZoneCoverageState::Covered,
            });
        }

        let invalidated = (zone.state == ZoneCoverageState::Stale)
            || (zone.state != ZoneCoverageState::Covered
                && !zone.calibration_invalidations.is_empty());
        let invalidated_by_trigger = if zone.state != ZoneCoverageState::Covered
            && !zone.calibration_invalidations.is_empty()
        {
            Some("calibration_withdrawn".to_owned())
        } else if zone.state == ZoneCoverageState::Stale {
            Some("stale_coverage_evidence".to_owned())
        } else {
            None
        };

        let input = CertifiedAbsenceInput {
            anchor: anchor.clone(),
            domain_spec: AbsenceDomainSpec {
                absence_id: zone_absence_id(zone),
                predicate: predicate.to_owned(),
                domain: domain.clone(),
                site_lineage: anchor.site_lineage.clone(),
                interval_start_ns,
                interval_end_ns,
                required_sensor_ids,
            },
            continuity: AbsenceContinuityWitness {
                continuity: if is_certifiably_covered {
                    CoverageContinuity::Continuous
                } else if zone.state == ZoneCoverageState::Stale {
                    CoverageContinuity::Gapped
                } else {
                    CoverageContinuity::Unknown
                },
                gap_intervals_ns: Vec::new(),
                max_allowable_gap_ns: 0,
                observed_frame_count: if is_certifiably_covered {
                    zone.witnesses.len() as u64
                } else {
                    0
                },
                clock_uncertainty_ns: 0,
                max_clock_uncertainty_ns: 0,
                stream_discontinuities: 0,
            },
            authorization: AbsenceAuthorizationWitness {
                principal_id: principal.as_str().to_owned(),
                contract_basis_digest: basis.basis_digest(),
                capability_ids: BTreeSet::from([CAPABILITY_SITUATION_READ.to_owned()]),
                authorized_domains: BTreeSet::from([domain.clone()]),
                redacted_domains: BTreeSet::new(),
                policy_epoch: zone_policy_epoch,
                privacy_epoch: zone_privacy_epoch,
                revoked: false,
            },
            coverage: AbsenceCoverageWitnessRef {
                witnesses: coverage_witnesses,
            },
            model_floor: AbsenceModelFloorWitness {
                model_generation_id: model_generation_id.clone(),
                calibration_generation_id: calibration_generation_id.clone(),
                recall_floor_bps: if is_certifiably_covered { 10_000 } else { 0 },
                required_recall_floor_bps: 10_000,
                min_target_pixels: 1,
                observed_effective_pixels: u32::from(is_certifiably_covered),
                model_available,
                abstained: false,
            },
            exclusions,
            validity: AbsenceValidityWindow {
                issued_at_ns: interval_start_ns,
                valid_until_ns: None,
                expected_policy_epoch,
                expected_privacy_epoch,
                expected_calibration_generation_id: calibration_generation_id,
                expected_model_generation_id: model_generation_id,
            },
            invalidation: AbsenceInvalidationWitness {
                triggers: BTreeSet::from([
                    "calibration_withdrawn".to_owned(),
                    "coverage_gap_detected".to_owned(),
                    "policy_epoch_changed".to_owned(),
                    "privacy_epoch_changed".to_owned(),
                    "stale_coverage_evidence".to_owned(),
                ]),
                invalidated,
                invalidated_by_trigger,
                invalidated_at_ns: invalidated.then_some(eval_now_ns),
                invalidating_evidence_digest: zone.calibration_invalidations.first().copied(),
            },
        };

        let obj = CertifiedAbsenceObject::evaluate(input, eval_now_ns)
            .map_err(|_| OrientError::Contract(ContractError::CoverageUncertified.into()))?;
        absences.push(obj);
    }

    absences.sort_by(|a, b| {
        a.domain_spec
            .absence_id
            .cmp(&b.domain_spec.absence_id)
            .then_with(|| a.absence_digest.cmp(&b.absence_digest))
    });
    Ok(absences)
}

/// Validates the compiled orientation [`WorldEnvelope`], [`CertifiedAbsenceObject`]s, cells, and
/// affordances through the single canonical [`WorldEnvelopeBuilder`] (`FSS-243`) contract.
///
/// Guarantees that:
/// - Every protected high-loss residual is retained (zero protected residuals dropped).
/// - Every `CertifiedAbsenceObject` matches the exact anchor and digest.
/// - The canonical `WorldEnvelopeBuilder` selection witness is computed and bound to the
///   orientation without creating a divergent second world-envelope model.
pub(super) fn verify_world_envelope_contract(
    world_envelope: &WorldEnvelope,
    cells: &[KnowledgeCell],
    certified_absences: &[CertifiedAbsenceObject],
    affordances: &[ActionAffordance],
) -> Result<BuiltWorldEnvelope, OrientError> {
    let mut candidates: Vec<WorldCandidate> = Vec::with_capacity(
        world_envelope.alternatives.len() + world_envelope.adversarial_residuals.len(),
    );
    for world in &world_envelope.alternatives {
        candidates.push(WorldCandidate {
            world: world.clone(),
            is_adversarial_residual: false,
            shared_failure_domains: BTreeSet::new(),
            plausibility_bps: 5_000,
        });
    }
    for residual in &world_envelope.adversarial_residuals {
        candidates.push(WorldCandidate {
            world: residual.clone(),
            is_adversarial_residual: residual.protected && residual.consequence_severity > 0,
            shared_failure_domains: BTreeSet::new(),
            plausibility_bps: 10_000,
        });
    }

    let protected_input_count = world_envelope
        .adversarial_residuals
        .iter()
        .filter(|w| w.protected)
        .count();

    let built = WorldEnvelopeBuilder::new(
        world_envelope.objective_id.clone(),
        world_envelope.anchor.clone(),
    )
    .map_err(envelope_error)?
    .with_knowledge_cells(cells.iter().cloned())
    .with_certified_absences(certified_absences.iter().cloned())
    .with_world_candidates(candidates)
    .with_affordances(affordances.iter().cloned())
    .with_common_invariants(world_envelope.common_invariants.iter().cloned())
    .with_coverage_boundary_handles(world_envelope.coverage_boundary_handles.iter().cloned())
    .build()
    .map_err(envelope_error)?;

    if built.selection_witness.protected_residual_count < protected_input_count {
        return Err(ContractError::ReconciliationRequired.into());
    }
    Ok(built)
}

/// Returns true iff at least one certified absence exists and every derived absence object is
/// `CertifiedComplete` or `BoundedComplete` (never `Uncertified`).
#[must_use]
pub fn all_absences_certified(absences: &[CertifiedAbsenceObject]) -> bool {
    !absences.is_empty()
        && absences.iter().all(|abs| {
            matches!(
                abs.completeness,
                AbsenceCompleteness::CertifiedComplete | AbsenceCompleteness::BoundedComplete
            )
        })
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use fss_core::{CaptureInterval, TimestampNs};

    #[test]
    fn witness_epochs_never_merge_at_the_unsigned_limit() {
        assert_eq!(witness_epoch(0), Ok(1));
        assert_eq!(witness_epoch(u64::MAX - 1), Ok(u64::MAX));
        assert_eq!(
            witness_epoch(u64::MAX),
            Err(ContractError::ArithmeticOverflow)
        );
    }

    #[test]
    fn absence_intervals_preserve_the_last_possible_capture_and_reject_loss() {
        let convert = |first, last| {
            absence_interval(CaptureInterval {
                earliest: TimestampNs(first),
                latest: TimestampNs(last),
            })
        };
        let max = i128::from(u64::MAX);
        assert_eq!(convert(0, 0), Ok((0, 1)));
        assert_eq!(convert(3, 8), Ok((3, 9)));
        assert_eq!(convert(1, max - 1), Ok((1, u64::MAX)));
        assert_eq!(convert(2, 1), Err(ContractError::InvertedTimeInterval));
        for (start, end) in [(-1, 0), (0, max), (max, max), (0, i128::MAX)] {
            assert_eq!(convert(start, end), Err(ContractError::ArithmeticOverflow));
        }
    }
}
