#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T67` (`fss-rc-bridge-epic-tzu2o.129`): Independent falsifier for `RC-74` (`.128`).
//!
//! Proves the deployed agent read path (`fss orient`, `fss orient --compact`, and `fss-mcp`) uses
//! ONE certified world and absence contract (`FSS-243` `WorldEnvelopeBuilder`, `FSS-244`
//! `CertifiedAbsenceObject`, `FSS-245` `WorldFrontierGenerator`):
//! 1. Finite truth table over all 8 single-witness degradations (clock, continuity, calibration,
//!    recall/optical floor, material vs non-material exclusion, access/revocation/redaction,
//!    model generation & mutable `"latest"`, expiry & budget exhaustion), common-cause shared
//!    failure domain corroboration, order-invariance, and fail-closed plan revalidation.
//! 2. Direct deployed `world_absence::derive_certified_absences` + `agent_json::world_envelope`
//!    verification across empty, covered, frustum-only, stale, calibration-withdrawn, epoch-drifted,
//!    and daemon-transport-only (`daemon-zone:*`) inputs.
//! 3. Live process parity across fresh `fss`, `fss orient --compact`, and `fss-mcp` over a real
//!    imported MJPEG deployment: before coverage retention -> empty `certifiedAbsences`; after
//!    approval-gated `fss-event watch --retain-coverage` -> non-empty `certified_complete`
//!    `certifiedAbsences` with CLI/MCP/compact parity; after newer unanalyzed evidence makes the
//!    witness stale -> immediate flip to `uncertified` + `absenceClaimsCertified == false` +
//!    changed `envelopeId` and `decisionFingerprint` across CLI, MCP, and compact pulse!

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_cli::agent_json::{WorldSelection, world_envelope};
use fss_core::json_input::{Value, parse as parse_json};
use fss_core::{
    ActionAffordance, AffordanceClass, BudgetVector, CaptureInterval, Completeness, ContentDigest,
    CoverageContinuity, CoverageStopReason, CoverageWitness, LedgerAnchor, PossibleWorld,
    PrincipalId, TimestampNs, WorldEnvelope,
};
use fss_graph_algorithms::coverage::{CoverageObservation, SensorCoverageProjection};
use fss_graph_algorithms::d_separation::CausalDag;
use fss_graph_algorithms::failure_domains::{FailureDomain, FailureDomainKind};
use fss_graph_algorithms::projection::{AbsenceBoundary, GraphUniverse, ProjectionAuthorityScope};
use fss_reference::agent_orient::coverage::{
    CoverageAssessment, ZoneAssessment, ZoneCoverageState,
};
use fss_reference::agent_orient::world_absence::{
    all_absences_certified, derive_certified_absences,
};
use fss_reference::certified_absence::{
    AbsenceAuthorizationWitness, AbsenceCompleteness, AbsenceContinuityWitness,
    AbsenceCoverageWitnessRef, AbsenceDomainSpec, AbsenceExclusionKind, AbsenceExclusionRecord,
    AbsenceInvalidationWitness, AbsenceModelFloorWitness, AbsenceValidityWindow,
    CertifiedAbsenceError, CertifiedAbsenceInput, CertifiedAbsenceObject,
};
use fss_reference::ingest::ground_visibility::{
    CameraModel, Occlusion, OcclusionUnknownReason, ZoneVisibility,
};
use fss_reference::media_fixture::jpeg::{JpegConfig, Subsampling, encode_jpeg};
use fss_reference::world_envelope_builder::{
    UNCERTIFIED_ABSENCE_RESIDUAL_ID, WorldCandidate, WorldEnvelopeBuilder,
    WorldEnvelopeBuilderError, revalidate_affordance_against_envelope,
};
use fss_reference::world_frontier_generator::{
    CorroborationGroup, FrontierGenerationBudget, WorldFrontierGenerator, WorldSynthesisKind,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const SITE: &str = "site:rc-t67-world-absence";
const DOOR: &str = "door:0,0,96,32";
const WIDTH: u32 = 96;
const HEIGHT: u32 = 32;
const FRAMES: usize = 14;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TestResult<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..128 {
            let n = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("fss-rc-t67-{tag}-{pid}-{n}"));
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("temp dir capacity exceeded".into())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn test_anchor(seq: u64, policy_epoch: u64, privacy_epoch: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: SITE.to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        state_root: ContentDigest::sha256(format!("rc-t67-state:{seq}").as_bytes()),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch,
        privacy_epoch,
    }
}

fn certifiable_input(anchor: &LedgerAnchor) -> CertifiedAbsenceInput {
    let domain = "zone:north-driveway".to_owned();
    let sensor = "sensor:cam-north".to_owned();
    let predicate = "no_unauthorized_entry_in_zone".to_owned();
    let auth_domains = BTreeSet::from([domain.clone(), sensor.clone()]);
    let witness = CoverageWitness {
        anchor: anchor.clone(),
        authorized_domain: auth_domains.clone(),
        observed_domain: auth_domains,
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: predicate.clone(),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: anchor.policy_epoch,
        observed_generation: anchor.policy_epoch,
    };
    CertifiedAbsenceInput {
        anchor: anchor.clone(),
        domain_spec: AbsenceDomainSpec {
            absence_id: "absence:rc-t67:north".to_owned(),
            predicate,
            domain: domain.clone(),
            site_lineage: anchor.site_lineage.clone(),
            interval_start_ns: 1_000_000_000,
            interval_end_ns: 2_000_000_000,
            required_sensor_ids: BTreeSet::from([sensor]),
        },
        continuity: AbsenceContinuityWitness {
            continuity: CoverageContinuity::Continuous,
            gap_intervals_ns: Vec::new(),
            max_allowable_gap_ns: 10_000_000,
            observed_frame_count: 30,
            clock_uncertainty_ns: 1_000_000,
            max_clock_uncertainty_ns: 5_000_000,
            stream_discontinuities: 0,
        },
        authorization: AbsenceAuthorizationWitness {
            principal_id: "principal:rc-t67".to_owned(),
            contract_basis_digest: ContentDigest::sha256(b"basis:rc-t67"),
            capability_ids: BTreeSet::from(["cap:situation:read".to_owned()]),
            authorized_domains: BTreeSet::from([domain]),
            redacted_domains: BTreeSet::new(),
            policy_epoch: anchor.policy_epoch,
            privacy_epoch: anchor.privacy_epoch,
            revoked: false,
        },
        coverage: AbsenceCoverageWitnessRef {
            witnesses: vec![witness],
        },
        model_floor: AbsenceModelFloorWitness {
            model_generation_id: "model:detector-v2.1".to_owned(),
            calibration_generation_id: "cal:rig-2026-12-01".to_owned(),
            recall_floor_bps: 9_800,
            required_recall_floor_bps: 9_500,
            min_target_pixels: 32,
            observed_effective_pixels: 48,
            model_available: true,
            abstained: false,
        },
        exclusions: Vec::new(),
        validity: AbsenceValidityWindow {
            issued_at_ns: 1_000_000_000,
            valid_until_ns: Some(3_000_000_000),
            expected_policy_epoch: anchor.policy_epoch,
            expected_privacy_epoch: anchor.privacy_epoch,
            expected_calibration_generation_id: "cal:rig-2026-12-01".to_owned(),
            expected_model_generation_id: "model:detector-v2.1".to_owned(),
        },
        invalidation: AbsenceInvalidationWitness {
            triggers: BTreeSet::from([
                "calibration_withdrawn".to_owned(),
                "coverage_gap".to_owned(),
            ]),
            invalidated: false,
            invalidated_by_trigger: None,
            invalidated_at_ns: None,
            invalidating_evidence_digest: None,
        },
    }
}

fn stand_down_action() -> ActionAffordance {
    ActionAffordance {
        affordance_id: "aff:stand-down".to_owned(),
        operation: "plan".to_owned(),
        target: "zone:north-driveway".to_owned(),
        rationale: "Stand down alert only when absence is certified.".to_owned(),
        class: AffordanceClass::Robust,
        supported_worlds: BTreeSet::from(["world:nominal-clear".to_owned()]),
        unsafe_worlds: BTreeSet::new(),
        required_capabilities: BTreeSet::from(["cap:plan:prepare".to_owned()]),
        cost: BudgetVector::ZERO,
        reversible: true,
        branch_predicate: None,
    }
}

fn nominal_clear_candidate(anchor: &LedgerAnchor) -> WorldCandidate {
    WorldCandidate {
        world: PossibleWorld {
            world_id: "world:nominal-clear".to_owned(),
            description: "Driveway clear under certified coverage.".to_owned(),
            claim_ids: BTreeSet::from(["claim:driveway:clear".to_owned()]),
            evidence: vec![anchor.state_root],
            consequence_severity: 1,
            protected: false,
        },
        is_adversarial_residual: false,
        shared_failure_domains: BTreeSet::new(),
        plausibility_bps: 9_000,
    }
}

#[test]
fn rc_t67_single_witness_ablation_truth_table_and_common_cause_guard() -> TestResult {
    let anchor = test_anchor(10, 1, 1);
    let eval_now = 2_500_000_000_u64;

    // Baseline: all 8 witnesses intact -> CertifiedComplete -> stand-down action IS permitted!
    let base_abs = CertifiedAbsenceObject::evaluate(certifiable_input(&anchor), eval_now)?;
    assert_eq!(
        base_abs.completeness,
        AbsenceCompleteness::CertifiedComplete
    );
    assert!(base_abs.refusal_reasons.is_empty());

    let action = stand_down_action();
    let base_env = WorldEnvelopeBuilder::new("obj:rc-t67", anchor.clone())?
        .with_certified_absences([base_abs.clone()])
        .with_world_candidates([nominal_clear_candidate(&anchor)])
        .with_affordances([action.clone()])
        .build()?;
    assert!(
        !base_env
            .envelope
            .adversarial_residuals
            .iter()
            .any(|w| w.world_id == UNCERTIFIED_ABSENCE_RESIDUAL_ID)
    );
    revalidate_affordance_against_envelope(base_env.envelope_digest, &base_env.envelope, &action)?;

    // Independent finite truth table: degrade EACH single witness separately and assert exact
    // completeness, exact refusal token, residual injection, and action refusal!
    type WitnessAblation = Box<dyn Fn(&mut CertifiedAbsenceInput)>;
    let cases: Vec<(&str, &str, WitnessAblation, u64)> = vec![
        (
            "clock_uncertainty",
            "clock_uncertainty_exceeded",
            Box::new(|inp| inp.continuity.clock_uncertainty_ns = 9_000_000),
            eval_now,
        ),
        (
            "continuity_gap",
            "continuity_gap_exceeds_bound",
            Box::new(|inp| {
                inp.continuity.continuity = CoverageContinuity::Gapped;
                inp.continuity.gap_intervals_ns = vec![(1_100_000_000, 1_500_000_000)];
            }),
            eval_now,
        ),
        (
            "calibration_mismatch",
            "calibration_generation_mismatch",
            Box::new(|inp| {
                inp.model_floor.calibration_generation_id = "cal:rig-stale-2025".to_owned();
            }),
            eval_now,
        ),
        (
            "recall_floor",
            "model_recall_below_floor",
            Box::new(|inp| inp.model_floor.recall_floor_bps = 8_000),
            eval_now,
        ),
        (
            "optical_floor",
            "below_optical_resolution_floor",
            Box::new(|inp| inp.model_floor.observed_effective_pixels = 8),
            eval_now,
        ),
        (
            "material_exclusion",
            "material_exclusion:excl:truck-occlusion",
            Box::new(|inp| {
                inp.exclusions.push(AbsenceExclusionRecord {
                    exclusion_id: "excl:truck-occlusion".to_owned(),
                    kind: AbsenceExclusionKind::Occlusion,
                    affected_domain: "zone:north-driveway".to_owned(),
                    interval_start_ns: 1_200_000_000,
                    interval_end_ns: 1_800_000_000,
                    material_to_predicate: true,
                });
            }),
            eval_now,
        ),
        (
            "access_revoked",
            "authorization_revoked",
            Box::new(|inp| inp.authorization.revoked = true),
            eval_now,
        ),
        (
            "domain_redacted",
            "domain_redacted_not_observable",
            Box::new(|inp| {
                inp.authorization
                    .redacted_domains
                    .insert("zone:north-driveway".to_owned());
            }),
            eval_now,
        ),
        (
            "model_generation",
            "model_generation_mismatch",
            Box::new(|inp| {
                inp.model_floor.model_generation_id = "model:detector-v1.0".to_owned();
            }),
            eval_now,
        ),
        (
            "budget_exhausted_witness",
            "coverage_witness_not_certifying",
            Box::new(|inp| {
                inp.coverage.witnesses[0].stop_reason = CoverageStopReason::BudgetExhausted;
            }),
            eval_now,
        ),
        (
            "expired_witness",
            "validity_window_expired",
            Box::new(|_| {}),
            3_500_000_000,
        ),
    ];

    for (case_name, expected_refusal, mutate, now) in cases {
        let mut inp = certifiable_input(&anchor);
        mutate(&mut inp);
        let degraded = CertifiedAbsenceObject::evaluate(inp, now)?;
        assert_eq!(
            degraded.completeness,
            AbsenceCompleteness::Uncertified,
            "case {case_name} must flip completeness to Uncertified"
        );
        assert!(
            degraded
                .refusal_reasons
                .iter()
                .any(|r| r == expected_refusal),
            "case {case_name} missing expected refusal {expected_refusal}: {:?}",
            degraded.refusal_reasons
        );

        // The original robust action cannot be admitted on the expanded world set.
        let expanded = || {
            Ok::<_, WorldEnvelopeBuilderError>(
                WorldEnvelopeBuilder::new("obj:rc-t67", anchor.clone())?
                    .with_certified_absences([degraded.clone()])
                    .with_world_candidates([nominal_clear_candidate(&anchor)]),
            )
        };
        assert!(matches!(
            expanded()?.with_affordances([action.clone()]).build(),
            Err(WorldEnvelopeBuilderError::Contract(
                fss_core::ContractError::EvidenceRequired
            ))
        ));
        let degraded_env = expanded()?.build()?;
        assert_ne!(
            degraded_env.envelope_digest, base_env.envelope_digest,
            "case {case_name} must change WorldEnvelope digest"
        );
        assert!(
            degraded_env
                .envelope
                .adversarial_residuals
                .iter()
                .any(|w| w.world_id == UNCERTIFIED_ABSENCE_RESIDUAL_ID),
            "case {case_name} must retain protected uncertified-absence residual"
        );
        // Bound plan from certified baseline is stale (EnvelopeDigestStale), AND even re-bound to
        // the degraded digest, the action is REFUSED as ActionUnsafeInRetainedWorlds!
        let stale_err = revalidate_affordance_against_envelope(
            base_env.envelope_digest,
            &degraded_env.envelope,
            &action,
        );
        assert!(matches!(
            stale_err,
            Err(WorldEnvelopeBuilderError::EnvelopeDigestStale { .. })
        ));
        let mut rebound = action.clone();
        rebound
            .unsafe_worlds
            .insert(UNCERTIFIED_ABSENCE_RESIDUAL_ID.into());
        let unsafe_err = revalidate_affordance_against_envelope(
            degraded_env.envelope_digest,
            &degraded_env.envelope,
            &rebound,
        );
        assert!(
            matches!(
                unsafe_err,
                Err(WorldEnvelopeBuilderError::ActionUnsafeInRetainedWorlds { .. })
            ),
            "case {case_name} must block stand-down action, got {unsafe_err:?}"
        );
    }

    // Non-material exclusion yields BoundedComplete (never silently CertifiedComplete).
    let mut non_mat = certifiable_input(&anchor);
    non_mat.exclusions.push(AbsenceExclusionRecord {
        exclusion_id: "excl:outer-privacy-mask".to_owned(),
        kind: AbsenceExclusionKind::PrivacyMask,
        affected_domain: "zone:street-margin".to_owned(),
        interval_start_ns: 1_000_000_000,
        interval_end_ns: 2_000_000_000,
        material_to_predicate: false,
    });
    let bounded = CertifiedAbsenceObject::evaluate(non_mat, eval_now)?;
    assert_eq!(bounded.completeness, AbsenceCompleteness::BoundedComplete);

    // Mutable "latest" generation pin is rejected fail-closed at construction!
    let mut mutable_model = certifiable_input(&anchor);
    mutable_model.model_generation_id_set("model:latest");
    assert!(matches!(
        CertifiedAbsenceObject::evaluate(mutable_model, eval_now),
        Err(CertifiedAbsenceError::MutableGenerationForbidden(_))
    ));

    // Common-cause shared failure domain pair CANNOT masquerade as independent corroboration.
    let coverage = SensorCoverageProjection::build(
        SITE,
        &[
            CoverageObservation {
                sensor_id: "cam-a".to_owned(),
                zone_scope: "north".to_owned(),
                witnesses: 4,
            },
            CoverageObservation {
                sensor_id: "cam-b".to_owned(),
                zone_scope: "north".to_owned(),
                witnesses: 4,
            },
        ],
    )?;
    let domains = vec![FailureDomain::new(
        FailureDomainKind::Network,
        "poe-switch-north",
        &["cam-a".to_owned(), "cam-b".to_owned()],
    )?];
    let auth = ProjectionAuthorityScope::active_for(GraphUniverse::GSensor, 1, 1);
    let dag = CausalDag::from_failure_domains(
        &coverage,
        &domains,
        anchor.clone(),
        ContentDigest::sha256(b"rc-t67:history-root"),
        &auth,
        AbsenceBoundary::CertifiedComplete {
            coverage_witness_digest: ContentDigest::sha256(b"rc-t67:cov-complete"),
        },
        false,
    )?;
    let frontier = WorldFrontierGenerator::new("obj:rc-t67-corrob", anchor.clone())?
        .with_causal_dag(&dag)
        .with_budget(FrontierGenerationBudget {
            max_material_alternatives: 0,
            ..FrontierGenerationBudget::default()
        })
        .with_corroboration_groups([CorroborationGroup {
            group_id: "corrob:north".to_owned(),
            claim_ids: BTreeSet::from(["claim:entry:1".to_owned()]),
            sensor_node_ids: vec!["sensor/cam-a".to_owned(), "sensor/cam-b".to_owned()],
            conditioned_node_ids: Vec::new(),
            consequence_severity: 5,
            required_clamp_ids: BTreeSet::from(["clamp:independent-corroboration".to_owned()]),
        }])
        .generate()?;
    assert!(
        frontier
            .receipt
            .world_provenance
            .get("world:residual:shared-failure:corrob:north")
            == Some(&WorldSynthesisKind::SharedFailureDomainConfounded),
        "common-cause PoE pair must synthesize SharedFailureDomainConfounded residual"
    );
    assert!(
        !frontier.built.envelope.adversarial_residuals.is_empty(),
        "protected shared-failure residual must survive max_material_alternatives(0)"
    );

    // Order invariance: permuting exclusions & witnesses yields bit-identical absence_digest.
    let mut perm_a = certifiable_input(&anchor);
    let mut perm_b = certifiable_input(&anchor);
    let e1 = AbsenceExclusionRecord {
        exclusion_id: "excl:a".to_owned(),
        kind: AbsenceExclusionKind::PrivacyMask,
        affected_domain: "zone:outer-a".to_owned(),
        interval_start_ns: 1_000_000_000,
        interval_end_ns: 1_500_000_000,
        material_to_predicate: false,
    };
    let e2 = AbsenceExclusionRecord {
        exclusion_id: "excl:b".to_owned(),
        kind: AbsenceExclusionKind::PrivacyMask,
        affected_domain: "zone:outer-b".to_owned(),
        interval_start_ns: 1_500_000_000,
        interval_end_ns: 2_000_000_000,
        material_to_predicate: false,
    };
    perm_a.exclusions = vec![e1.clone(), e2.clone()];
    perm_b.exclusions = vec![e2, e1];
    let obj_a = CertifiedAbsenceObject::evaluate(perm_a, eval_now)?;
    let obj_b = CertifiedAbsenceObject::evaluate(perm_b, eval_now)?;
    assert_eq!(obj_a.absence_digest, obj_b.absence_digest);
    assert_eq!(
        obj_a.to_world_envelope_json(),
        obj_b.to_world_envelope_json()
    );

    Ok(())
}

trait MutateModelExt {
    fn model_generation_id_set(&mut self, value: &str);
}

impl MutateModelExt for CertifiedAbsenceInput {
    fn model_generation_id_set(&mut self, value: &str) {
        self.model_floor.model_generation_id = value.to_owned();
    }
}

#[test]
fn rc_t67_deployed_agent_orient_bridge_emits_real_certified_absences_and_degrades() -> TestResult {
    let anchor = test_anchor(42, 2, 3);
    let basis = fss_core::contract_basis::probe_contract_basis();
    let principal = PrincipalId::parse("operator:rc-t67")?;
    let w_digest = ContentDigest::sha256(b"witness:door:1");
    let pipe_gen = ContentDigest::sha256(b"pipeline:v2");

    // 1. No coverage retained -> empty certifiedAbsences (never invents unsupported negatives!).
    let none_abs = derive_certified_absences(&anchor, &basis, &principal, None, 5_000_000_000)?;
    assert!(none_abs.is_empty());
    assert!(!all_absences_certified(&none_abs));

    // 2. Covered recorded zone -> CertifiedComplete + non-empty certifiedAbsences JSON!
    let covered_zone = ZoneAssessment {
        sensor_id: Some("sensor:door".to_owned()),
        scope: "zone:door".to_owned(),
        native_sample: None,
        native_exclusion: None,
        zone_id: "door".to_owned(),
        state: ZoneCoverageState::Covered,
        window: Some(CaptureInterval {
            earliest: TimestampNs(1_000_000_000),
            latest: TimestampNs(2_000_000_000),
        }),
        pipeline_generation: Some(pipe_gen),
        witnesses: vec![w_digest],
        health_conflicts: Vec::new(),
        calibration_invalidations: Vec::new(),
        basis: Some(anchor.clone()),
        gaps: Vec::new(),
        visibility: None,
        pose_provenance: None,
        pose_uncertainty: None,
        pose_robustness: None,
    };
    let covered_assessment = CoverageAssessment {
        zones: vec![covered_zone.clone()],
        record_count: 1,
    };
    let covered_abs = derive_certified_absences(
        &anchor,
        &basis,
        &principal,
        Some(&covered_assessment),
        5_000_000_000,
    )?;
    assert_eq!(covered_abs.len(), 1);
    assert_eq!(
        covered_abs[0].completeness,
        AbsenceCompleteness::CertifiedComplete
    );
    assert!(all_absences_certified(&covered_abs));

    // Serialize through live agent_json::world_envelope and verify exact schema fields!
    let env = WorldEnvelope {
        envelope_id: "worlds:rc-t67-bridge".to_owned(),
        objective_id: "obj:rc-t67-bridge".to_owned(),
        anchor: anchor.clone(),
        nominal_claim_ids: BTreeSet::new(),
        certified_core_claim_ids: BTreeSet::new(),
        alternatives: Vec::new(),
        adversarial_residuals: Vec::new(),
        common_invariants: BTreeSet::new(),
        coverage_boundary_handles: BTreeSet::new(),
    };
    let rendered = world_envelope(
        &env,
        &[],
        &[],
        &WorldSelection {
            candidate_world_count: 1,
            stop_reason: "complete",
            certified_absences: &covered_abs,
        },
    );
    let parsed = parse_json(&rendered)?;
    let arr = parsed
        .object()
        .and_then(|o| o.get("certifiedAbsences"))
        .and_then(Value::array)
        .ok_or("missing certifiedAbsences array")?;
    assert_eq!(arr.len(), 1);
    let item = arr[0].object().ok_or("expected absence object")?;
    assert_eq!(item["completeness"].text(), Some("certified_complete"));
    assert_eq!(item["domain"].text(), Some("sensor:door zone:door"));
    assert!(
        item["coverageWitnessIds"]
            .array()
            .is_some_and(|w| !w.is_empty())
    );

    // 3. Frustum-only (occlusion_unknown) -> BoundedComplete (never falsely CertifiedComplete!).
    let mut frustum_zone = covered_zone.clone();
    frustum_zone.visibility = Some(ZoneVisibility {
        camera_model: CameraModel::CalibratedPose,
        grid: 8,
        threshold_ppm: 1_000_000,
        samples: 10,
        visible: 10,
        outside_frustum: 0,
        occluded: 0,
        privacy_masked: 0,
        occlusion: Occlusion::Unknown(OcclusionUnknownReason::NoSceneMesh),
    });
    let frustum_abs = derive_certified_absences(
        &anchor,
        &basis,
        &principal,
        Some(&CoverageAssessment {
            zones: vec![frustum_zone],
            record_count: 1,
        }),
        5_000_000_000,
    )?;
    assert_eq!(
        frustum_abs[0].completeness,
        AbsenceCompleteness::BoundedComplete
    );

    // 4. Calibration withdrawal -> Uncertified with invalidated:calibration_withdrawn.
    let mut cal_withdrawn = covered_zone.clone();
    cal_withdrawn.state = ZoneCoverageState::NotObservable;
    cal_withdrawn.calibration_invalidations = vec![ContentDigest::sha256(b"cal-withdraw")];
    let cal_abs = derive_certified_absences(
        &anchor,
        &basis,
        &principal,
        Some(&CoverageAssessment {
            zones: vec![cal_withdrawn],
            record_count: 1,
        }),
        5_000_000_000,
    )?;
    assert_eq!(cal_abs[0].completeness, AbsenceCompleteness::Uncertified);
    assert!(
        cal_abs[0]
            .refusal_reasons
            .iter()
            .any(|r| r == "invalidated:calibration_withdrawn")
    );
    assert!(!all_absences_certified(&cal_abs));

    // 5. Policy epoch drift between witness basis and current anchor -> Uncertified.
    let mut drifted = covered_zone.clone();
    drifted.basis = Some(test_anchor(40, 1, 3));
    let drift_abs = derive_certified_absences(
        &anchor,
        &basis,
        &principal,
        Some(&CoverageAssessment {
            zones: vec![drifted],
            record_count: 1,
        }),
        5_000_000_000,
    )?;
    assert_eq!(drift_abs[0].completeness, AbsenceCompleteness::Uncertified);
    assert!(
        drift_abs[0]
            .refusal_reasons
            .iter()
            .any(|r| r == "policy_epoch_stale")
    );

    // 6. Healthy daemon transport sample (`daemon-zone:*`) -> ALWAYS Uncertified!
    let mut daemon_zone = covered_zone;
    daemon_zone.scope = "daemon-zone:front".to_owned();
    let daemon_abs = derive_certified_absences(
        &anchor,
        &basis,
        &principal,
        Some(&CoverageAssessment {
            zones: vec![daemon_zone],
            record_count: 1,
        }),
        5_000_000_000,
    )?;
    assert_eq!(daemon_abs[0].completeness, AbsenceCompleteness::Uncertified);
    assert!(!all_absences_certified(&daemon_abs));

    Ok(())
}

fn quiet_mjpeg(level: u8) -> TestResult<Vec<u8>> {
    let config = JpegConfig {
        quality: 90,
        subsampling: Subsampling::Grayscale,
        restart_interval: 0,
        custom_markers: Vec::new(),
    };
    let mut stream = Vec::new();
    let pixels = vec![level; (WIDTH * HEIGHT) as usize];
    for _ in 0..FRAMES {
        stream.extend(encode_jpeg(WIDTH, HEIGHT, &pixels, &config)?);
    }
    Ok(stream)
}

fn import_mjpeg(
    dir: &Path,
    root: &Path,
    name: &str,
    bytes: &[u8],
    start_ns: &str,
) -> TestResult<String> {
    let input = dir.join(format!("{name}.mjpeg"));
    fs::write(&input, bytes)?;
    let out = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-file",
    ))
    .args(["import", "--root"])
    .arg(root)
    .args(["--site", SITE, "--input"])
    .arg(&input)
    .args([
        "--sensor",
        "sensor:quiet",
        "--stream",
        &format!("stream:{name}"),
    ])
    .args([
        "--media-format",
        "mjpeg",
        "--receive-time-ns",
        "10000000000000",
        "--capture-start-ns",
        start_ns,
        "--capture-uncertainty-ns",
        "1000000",
        "--assumed-fps",
        "10",
    ])
    .output()?;
    assert!(
        out.status.success(),
        "fss-file import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = fs::remove_file(&input);
    String::from_utf8(out.stdout)?
        .lines()
        .find_map(|line| line.strip_prefix("import_identity=").map(str::to_owned))
        .ok_or_else(|| "import_identity missing".into())
}

fn run_mcp_orient(root: &Path) -> TestResult<Value> {
    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"rc-t67","version":"1"}}}"#;
    let ready = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"session_orient","arguments":{"view":"brief"}}}"#;
    let mut child = Command::new(env!("CARGO_BIN_EXE_fss-mcp"))
        .arg("--root")
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{init}\n{ready}\n{req}")?;
    }
    let out = child.wait_with_output()?;
    assert!(
        out.status.success(),
        "fss-mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    let mut lines = stdout.lines();
    let init_rpc = parse_json(lines.next().ok_or("missing initialization")?)?;
    assert!(
        init_rpc
            .object()
            .is_some_and(|fields| fields.contains_key("result"))
    );
    let rpc = parse_json(lines.next().ok_or("missing session_orient reply")?)?;
    assert_eq!(
        rpc.object()
            .and_then(|fields| fields.get("id"))
            .and_then(Value::integer),
        Some(2)
    );
    assert!(lines.next().is_none());
    let text = rpc
        .object()
        .and_then(|o| o.get("result"))
        .and_then(Value::object)
        .and_then(|r| r.get("content"))
        .and_then(Value::array)
        .and_then(|a| a.first())
        .and_then(Value::object)
        .and_then(|c| c.get("text"))
        .and_then(Value::text)
        .ok_or("missing fss-mcp tool content text")?;
    Ok(parse_json(text)?)
}

fn extract_world_absences(envelope: &Value) -> TestResult<Vec<(String, String)>> {
    let arr = envelope
        .object()
        .and_then(|o| o.get("payload"))
        .and_then(Value::object)
        .and_then(|p| p.get("situationFrame"))
        .and_then(Value::object)
        .and_then(|f| f.get("worldEnvelope"))
        .and_then(Value::object)
        .and_then(|w| w.get("certifiedAbsences"))
        .and_then(Value::array)
        .ok_or("missing situationFrame.worldEnvelope.certifiedAbsences")?;
    let mut out = Vec::new();
    for item in arr {
        let obj = item.object().ok_or("expected certifiedAbsence object")?;
        let domain = obj
            .get("domain")
            .and_then(Value::text)
            .ok_or("missing domain")?
            .to_owned();
        let comp = obj
            .get("completeness")
            .and_then(Value::text)
            .ok_or("missing completeness")?
            .to_owned();
        out.push((domain, comp));
    }
    Ok(out)
}

fn extract_absence_certified(envelope: &Value) -> TestResult<bool> {
    envelope
        .object()
        .and_then(|o| o.get("payload"))
        .and_then(Value::object)
        .and_then(|p| p.get("situationFrame"))
        .and_then(Value::object)
        .and_then(|f| f.get("coverage"))
        .and_then(Value::object)
        .and_then(|c| c.get("absenceClaimsCertified"))
        .and_then(Value::boolean)
        .ok_or_else(|| "missing absenceClaimsCertified".into())
}

fn extract_envelope_id(envelope: &Value) -> TestResult<String> {
    Ok(envelope
        .object()
        .and_then(|o| o.get("payload"))
        .and_then(Value::object)
        .and_then(|p| p.get("situationFrame"))
        .and_then(Value::object)
        .and_then(|f| f.get("worldEnvelope"))
        .and_then(Value::object)
        .and_then(|w| w.get("envelopeId"))
        .and_then(Value::text)
        .ok_or("missing envelopeId")?
        .to_owned())
}

fn fingerprint(envelope: &Value) -> TestResult<&str> {
    envelope
        .object()
        .and_then(|fields| fields.get("decisionFingerprint"))
        .and_then(Value::text)
        .ok_or_else(|| "missing decision fingerprint".into())
}

fn coverage_gaps(envelope: &Value) -> TestResult<&[Value]> {
    envelope
        .object()
        .and_then(|o| o.get("payload"))
        .and_then(Value::object)
        .and_then(|p| p.get("situationFrame"))
        .and_then(Value::object)
        .and_then(|f| f.get("coverage"))
        .and_then(Value::object)
        .and_then(|c| c.get("gaps"))
        .and_then(Value::array)
        .ok_or_else(|| "missing coverage gaps".into())
}

#[test]
fn rc_t67_live_cli_and_mcp_parity_roundtrip_and_stale_degradation() -> TestResult {
    let dir = TempDir::new("live-parity")?;
    let root = dir.0.join("deployment");

    // 1. Import quiet MJPEG recording — BEFORE retaining coverage, certifiedAbsences is empty!
    let import_id = import_mjpeg(&dir.0, &root, "quiet1", &quiet_mjpeg(40)?, "1000000000")?;

    let cli_before = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["orient", "--json", "--root"])
        .arg(&root)
        .args(["--view", "brief"])
        .output()?;
    assert!(cli_before.status.success());
    let before_val = parse_json(&String::from_utf8(cli_before.stdout)?)?;
    assert!(extract_world_absences(&before_val)?.is_empty());
    assert!(!extract_absence_certified(&before_val)?);
    let mcp_before = run_mcp_orient(&root)?;
    assert!(extract_world_absences(&mcp_before)?.is_empty());
    assert!(!extract_absence_certified(&mcp_before)?);

    // 2. Preview + retain real CoverageWitness via `fss-event watch --retain-coverage`.
    let preview = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-event",
    ))
    .args(["watch", "--root"])
    .arg(&root)
    .args([
        "--site",
        SITE,
        "--import-id",
        &import_id,
        "--interpretation",
        "gray",
        "--zone",
        DOOR,
    ])
    .output()?;
    assert!(
        preview.status.success(),
        "fss-event watch preview failed: {}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let preview_json = parse_json(&String::from_utf8(preview.stdout)?)?;
    let approval = preview_json
        .object()
        .and_then(|o| o.get("coverage"))
        .and_then(Value::object)
        .and_then(|c| c.get("approval_digest"))
        .and_then(Value::text)
        .ok_or("missing coverage approval_digest")?
        .to_owned();

    let retained = Command::new(fss_cli::multicall::test_shim_path(
        env!("CARGO_BIN_EXE_fss"),
        "fss-event",
    ))
    .args(["watch", "--root"])
    .arg(&root)
    .args([
        "--site",
        SITE,
        "--import-id",
        &import_id,
        "--interpretation",
        "gray",
        "--zone",
        DOOR,
        "--retain-coverage",
        &approval,
    ])
    .output()?;
    assert!(
        retained.status.success(),
        "fss-event watch retain failed: {}",
        String::from_utf8_lossy(&retained.stderr)
    );

    // 3. Fresh CLI + MCP + compact pulse MUST ALL agree on real certifiedAbsences!
    let cli_covered = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["orient", "--json", "--root"])
        .arg(&root)
        .args(["--view", "brief"])
        .output()?;
    assert!(cli_covered.status.success());
    let covered_val = parse_json(&String::from_utf8(cli_covered.stdout)?)?;
    let covered_absences = extract_world_absences(&covered_val)?;
    assert!(
        !covered_absences.is_empty(),
        "deployed orient must emit real certifiedAbsences once coverage is retained"
    );
    assert!(
        covered_absences
            .iter()
            .all(|(_, comp)| comp == "certified_complete"),
        "all retained quiet zones must be certified_complete: {covered_absences:?}"
    );
    assert!(extract_absence_certified(&covered_val)?);
    let covered_env_id = extract_envelope_id(&covered_val)?;

    let mcp_covered = run_mcp_orient(&root)?;
    assert_eq!(extract_world_absences(&mcp_covered)?, covered_absences);
    assert!(extract_absence_certified(&mcp_covered)?);
    assert_eq!(extract_envelope_id(&mcp_covered)?, covered_env_id);

    let compact_covered = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["orient", "--json", "--root"])
        .arg(&root)
        .args(["--view", "pulse", "--compact"])
        .output()?;
    assert!(compact_covered.status.success());
    let compact_covered_val = parse_json(&String::from_utf8(compact_covered.stdout)?)?;
    assert_eq!(
        compact_covered_val
            .object()
            .and_then(|o| o.get("absenceCertified"))
            .and_then(Value::boolean),
        Some(true)
    );

    // 4. Degrade ONE witness: commit newer unanalyzed evidence for the same sensor (stale!).
    let _newer_id = import_mjpeg(&dir.0, &root, "quiet2", &quiet_mjpeg(42)?, "5000000000")?;

    let cli_stale = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["orient", "--json", "--root"])
        .arg(&root)
        .args(["--view", "brief"])
        .output()?;
    assert!(cli_stale.status.success());
    let stale_val = parse_json(&String::from_utf8(cli_stale.stdout)?)?;
    let stale_absences = extract_world_absences(&stale_val)?;
    assert!(!stale_absences.is_empty());
    assert!(
        stale_absences.iter().all(|(_, comp)| comp == "uncertified"),
        "stale witness must flip every certifiedAbsence to uncertified: {stale_absences:?}"
    );
    assert!(!extract_absence_certified(&stale_val)?);
    let stale_env_id = extract_envelope_id(&stale_val)?;
    assert_ne!(
        stale_env_id, covered_env_id,
        "degrading one witness must change worldEnvelope.envelopeId"
    );

    let mcp_stale = run_mcp_orient(&root)?;
    assert_eq!(extract_world_absences(&mcp_stale)?, stale_absences);
    assert!(!extract_absence_certified(&mcp_stale)?);
    assert_eq!(extract_envelope_id(&mcp_stale)?, stale_env_id);
    assert_ne!(fingerprint(&covered_val)?, fingerprint(&stale_val)?);
    assert_ne!(fingerprint(&mcp_covered)?, fingerprint(&mcp_stale)?);
    let gaps = coverage_gaps(&stale_val)?;
    assert_eq!(gaps.len(), 1);
    assert!(gaps[0].text().is_some_and(|gap| gap.contains("stale")));
    assert_eq!(coverage_gaps(&mcp_stale)?, gaps);

    let compact_stale = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["orient", "--json", "--root"])
        .arg(&root)
        .args(["--view", "pulse", "--compact"])
        .output()?;
    assert!(
        compact_stale.status.success(),
        "stale compact orient exited {:?}, stdout={} stderr={}",
        compact_stale.status.code(),
        String::from_utf8_lossy(&compact_stale.stdout),
        String::from_utf8_lossy(&compact_stale.stderr),
    );
    let wire = String::from_utf8(compact_stale.stdout)?;
    assert!(
        wire.len() <= fss_cli::compact_envelope::COMPACT_PULSE_MAX_BYTES,
        "stale Pulse measured {} bytes: {wire}",
        wire.len()
    );
    let compact_stale_val = parse_json(&wire)?;
    assert_ne!(
        fingerprint(&compact_covered_val)?,
        fingerprint(&compact_stale_val)?
    );
    assert_eq!(
        compact_stale_val
            .object()
            .and_then(|fields| fields.get("coverageGaps"))
            .and_then(Value::array),
        Some(gaps)
    );
    assert_eq!(
        compact_stale_val
            .object()
            .and_then(|o| o.get("absenceCertified"))
            .and_then(Value::boolean),
        Some(false)
    );

    // The full Pulse must account for the rollup without losing a critical item.
    let full_pulse = Command::new(env!("CARGO_BIN_EXE_fss"))
        .args(["orient", "--json", "--root"])
        .arg(&root)
        .args(["--view", "pulse", "--full"])
        .output()?;
    assert!(full_pulse.status.success());
    let pulse = parse_json(&String::from_utf8(full_pulse.stdout)?)?;
    assert_eq!(fingerprint(&pulse)?, fingerprint(&compact_stale_val)?);
    assert_eq!(coverage_gaps(&pulse)?, gaps);
    assert!(!extract_absence_certified(&pulse)?);
    let receipt = pulse
        .object()
        .and_then(|o| o.get("payload"))
        .and_then(Value::object)
        .and_then(|p| p.get("compressionReceipt"))
        .and_then(Value::object)
        .ok_or("missing pulse compression receipt")?;
    assert!(
        receipt
            .get("omittedClasses")
            .and_then(Value::array)
            .is_some_and(|classes| classes
                .iter()
                .any(|v| v.text() == Some("zone_coverage_detail")))
    );
    assert_eq!(
        receipt
            .get("criticalPreservation")
            .and_then(Value::object)
            .and_then(|fields| fields.get("omittedCriticalItems"))
            .and_then(Value::integer),
        Some(0)
    );
    Ok(())
}
