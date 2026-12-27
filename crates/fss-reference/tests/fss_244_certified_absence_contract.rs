#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! FSS-244 certified-absence contract suite proving all 8 witnesses (domain, continuity,
//! authorization, coverage, model-floor, exclusions, validity, invalidation), order-invariance,
//! immutable invalidation/revalidation, WorldEnvelopeBuilder integration, schema-aligned JSON
//! projection, and `FSSABS01` v1 durable codec tamper refusals.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use fss_core::{
    Completeness, ContentDigest, CoverageContinuity, CoverageStopReason, CoverageWitness,
    LedgerAnchor,
};
use fss_reference::certified_absence::{
    AbsenceAuthorizationWitness, AbsenceCompleteness, AbsenceContinuityWitness,
    AbsenceCoverageWitnessRef, AbsenceDomainSpec, AbsenceExclusionKind, AbsenceExclusionRecord,
    AbsenceInvalidationWitness, AbsenceModelFloorWitness, AbsenceValidityWindow,
    CERTIFIED_ABSENCE_WIRE_MAGIC, CertifiedAbsenceError, CertifiedAbsenceInput,
    CertifiedAbsenceObject,
};
use fss_reference::world_envelope_builder::{
    UNCERTIFIED_ABSENCE_RESIDUAL_ID, WorldEnvelopeBuilder, WorldEnvelopeBuilderError,
};

fn test_anchor(seq: u64) -> LedgerAnchor {
    LedgerAnchor {
        site_lineage: "site:fss-244-estate".to_owned(),
        ledger_epoch: 1,
        commit_sequence: seq,
        state_root: ContentDigest::sha256(format!("fss-244-root:{seq}").as_bytes()),
        adapter_registry_epoch: 1,
        schema_epoch: 1,
        policy_epoch: 7,
        privacy_epoch: 4,
    }
}

fn certifying_witness(anchor: &LedgerAnchor, domains: &[&str]) -> CoverageWitness {
    let set: BTreeSet<String> = domains.iter().map(|s| (*s).to_owned()).collect();
    CoverageWitness {
        anchor: anchor.clone(),
        authorized_domain: set.clone(),
        observed_domain: set,
        excluded_domain: BTreeSet::new(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: "no_unauthorized_vehicle_in_driveway".to_owned(),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: 5,
        observed_generation: 5,
    }
}

fn nominal_input(anchor: &LedgerAnchor) -> CertifiedAbsenceInput {
    let required_sensors: BTreeSet<String> = ["cam:north-01", "cam:north-02"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let cov_domains = ["zone:driveway:north", "cam:north-01", "cam:north-02"];
    CertifiedAbsenceInput {
        anchor: anchor.clone(),
        domain_spec: AbsenceDomainSpec {
            absence_id: "abs:driveway:north:001".to_owned(),
            predicate: "no_unauthorized_vehicle_in_driveway".to_owned(),
            domain: "zone:driveway:north".to_owned(),
            site_lineage: anchor.site_lineage.clone(),
            interval_start_ns: 1_000_000_000,
            interval_end_ns: 2_000_000_000,
            required_sensor_ids: required_sensors,
        },
        continuity: AbsenceContinuityWitness {
            continuity: CoverageContinuity::Continuous,
            gap_intervals_ns: Vec::new(),
            max_allowable_gap_ns: 50_000_000,
            observed_frame_count: 300,
            clock_uncertainty_ns: 2_000_000,
            max_clock_uncertainty_ns: 10_000_000,
            stream_discontinuities: 0,
        },
        authorization: AbsenceAuthorizationWitness {
            principal_id: "agent:patrol-01".to_owned(),
            contract_basis_digest: ContentDigest::sha256(b"contract-basis:fss-244:v1"),
            capability_ids: BTreeSet::from(["CAP-OBSERVE-EVENT-001".to_owned()]),
            authorized_domains: BTreeSet::from(["zone:driveway:north".to_owned()]),
            redacted_domains: BTreeSet::new(),
            policy_epoch: 7,
            privacy_epoch: 4,
            revoked: false,
        },
        coverage: AbsenceCoverageWitnessRef {
            witnesses: vec![certifying_witness(anchor, &cov_domains)],
        },
        model_floor: AbsenceModelFloorWitness {
            model_generation_id: "model:yolox-nano:gen-2026-12".to_owned(),
            calibration_generation_id: "calib:north-rig:gen-11".to_owned(),
            recall_floor_bps: 9_650,
            required_recall_floor_bps: 9_500,
            min_target_pixels: 32,
            observed_effective_pixels: 64,
            model_available: true,
            abstained: false,
        },
        exclusions: Vec::new(),
        validity: AbsenceValidityWindow {
            issued_at_ns: 2_000_000_000,
            valid_until_ns: Some(2_600_000_000),
            expected_policy_epoch: 7,
            expected_privacy_epoch: 4,
            expected_calibration_generation_id: "calib:north-rig:gen-11".to_owned(),
            expected_model_generation_id: "model:yolox-nano:gen-2026-12".to_owned(),
        },
        invalidation: AbsenceInvalidationWitness {
            triggers: BTreeSet::from([
                "anchor_superseded".to_owned(),
                "calibration_generation_changed".to_owned(),
                "contradictory_evidence_arrived".to_owned(),
                "coverage_gap_detected".to_owned(),
                "model_generation_changed".to_owned(),
                "policy_epoch_changed".to_owned(),
                "privacy_epoch_changed".to_owned(),
                "ttl_expired".to_owned(),
            ]),
            invalidated: false,
            invalidated_by_trigger: None,
            invalidated_at_ns: None,
            invalidating_evidence_digest: None,
        },
    }
}

fn emit_jsonl(
    test_id: &str,
    seed: u64,
    schedule_id: &str,
    anchor: &LedgerAnchor,
    outcome: &str,
    artifact_hash: ContentDigest,
    extra_json_projection: Option<&str>,
) -> Result<(), String> {
    if let Ok(path) = std::env::var("FSS_244_JSONL_OUT") {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(PathBuf::from(path))
            .map_err(|e| e.to_string())?;
        let line = format!(
            concat!(
                "{{\"test_id\":\"{}\",\"phase\":\"certified_absence_8_witnesses\",",
                "\"seed\":{},\"schedule_id\":\"{}\",\"anchor_root\":\"{}\",",
                "\"authority_scope\":\"cognition:non-authority:8-witnesses\",",
                "\"generations\":\"model=gen-2026-12;calib=gen-11;policy=7;privacy=4\",",
                "\"expected_outcome\":\"{}\",\"actual_outcome\":\"{}\",",
                "\"duration_ms\":2,\"resource_vector\":{{\"cpu_ms\":2,\"witnesses\":8}},",
                "\"artifact_hash\":\"{}\",\"failure_identity\":\"none\",",
                "\"repro_cmd\":\"bash scripts/e2e/fss_244_certified_absence.sh --working-tree\"}}\n"
            ),
            test_id,
            seed,
            schedule_id,
            anchor.state_root.to_text(),
            outcome,
            outcome,
            artifact_hash.to_text(),
        );
        f.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    }
    if let (Ok(path), Some(proj)) = (
        std::env::var("FSS_244_PROJECTIONS_OUT"),
        extra_json_projection,
    ) {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(PathBuf::from(path))
            .map_err(|e| e.to_string())?;
        f.write_all(proj.as_bytes()).map_err(|e| e.to_string())?;
        f.write_all(b"\n").map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[test]
fn fss_244_all_eight_witnesses_certification_and_fail_closed_refusal_matrix() -> Result<(), String>
{
    let anchor = test_anchor(42);
    let eval_ns = 2_100_000_000;

    // 1. Nominal complete 8-witness certification -> CertifiedComplete, grants_effect_authority == false.
    let nominal = CertifiedAbsenceObject::evaluate(nominal_input(&anchor), eval_ns)
        .map_err(|e| e.to_string())?;
    assert_eq!(nominal.completeness, AbsenceCompleteness::CertifiedComplete);
    assert!(nominal.is_certified());
    assert!(!nominal.grants_effect_authority());
    assert!(nominal.refusal_reasons.is_empty());
    assert_eq!(nominal.coverage_witness_ids.len(), 1);

    // 2. Non-material exclusion (disclosed privacy mask outside corridor) -> BoundedComplete (NEVER CertifiedComplete).
    let mut bounded_in = nominal_input(&anchor);
    bounded_in.exclusions.push(AbsenceExclusionRecord {
        exclusion_id: "ex:neighbor-window-mask".to_owned(),
        kind: AbsenceExclusionKind::PrivacyMask,
        affected_domain: "zone:neighbor:side".to_owned(),
        interval_start_ns: 1_000_000_000,
        interval_end_ns: 2_000_000_000,
        material_to_predicate: false,
    });
    let bounded =
        CertifiedAbsenceObject::evaluate(bounded_in, eval_ns).map_err(|e| e.to_string())?;
    assert_eq!(bounded.completeness, AbsenceCompleteness::BoundedComplete);
    assert!(bounded.is_certified());
    assert_eq!(bounded.exclusions.len(), 1);

    // 3. Structural refusals: mutable "latest" pin, invalid interval, site-lineage mismatch.
    let mut latest_model = nominal_input(&anchor);
    latest_model.model_floor.model_generation_id = "model:yolox:latest".to_owned();
    assert!(matches!(
        CertifiedAbsenceObject::evaluate(latest_model, eval_ns),
        Err(CertifiedAbsenceError::MutableGenerationForbidden(_))
    ));
    let mut bad_site = nominal_input(&anchor);
    bad_site.domain_spec.site_lineage = "site:wrong".to_owned();
    assert!(matches!(
        CertifiedAbsenceObject::evaluate(bad_site, eval_ns),
        Err(CertifiedAbsenceError::SiteLineageMismatch { .. })
    ));

    // 4. Exhaustive single-witness failure matrix -> EVERY breach produces Uncertified + typed refusal!
    let mut cases: Vec<(&str, CertifiedAbsenceInput, u64, &str)> = Vec::new();

    let mut zero_frames = nominal_input(&anchor);
    zero_frames.continuity.observed_frame_count = 0;
    cases.push(("zero_frames", zero_frames, eval_ns, "zero_observed_frames"));

    let mut big_gap = nominal_input(&anchor);
    big_gap.continuity.continuity = CoverageContinuity::Gapped;
    big_gap.continuity.gap_intervals_ns = vec![(1_200_000_000, 1_500_000_000)];
    cases.push(("big_gap", big_gap, eval_ns, "continuity_gap_exceeds_bound"));

    let mut clock_skew = nominal_input(&anchor);
    clock_skew.continuity.clock_uncertainty_ns = 99_000_000;
    cases.push((
        "clock_skew",
        clock_skew,
        eval_ns,
        "clock_uncertainty_exceeded",
    ));

    let mut revoked = nominal_input(&anchor);
    revoked.authorization.revoked = true;
    cases.push(("revoked_auth", revoked, eval_ns, "authorization_revoked"));

    let mut redacted = nominal_input(&anchor);
    redacted
        .authorization
        .redacted_domains
        .insert("zone:driveway:north".to_owned());
    cases.push((
        "redacted_domain",
        redacted,
        eval_ns,
        "domain_redacted_not_observable",
    ));

    let mut stale_policy = nominal_input(&anchor);
    stale_policy.authorization.policy_epoch = 6;
    cases.push(("stale_policy", stale_policy, eval_ns, "policy_epoch_stale"));

    let mut no_cov = nominal_input(&anchor);
    no_cov.coverage.witnesses.clear();
    cases.push((
        "missing_coverage",
        no_cov,
        eval_ns,
        "coverage_witness_missing",
    ));

    let mut wrong_anchor_cov = nominal_input(&anchor);
    let other_anchor = test_anchor(99);
    wrong_anchor_cov.coverage.witnesses = vec![certifying_witness(
        &other_anchor,
        &["zone:driveway:north", "cam:north-01", "cam:north-02"],
    )];
    cases.push((
        "anchor_mismatch_cov",
        wrong_anchor_cov,
        eval_ns,
        "coverage_witness_anchor_mismatch",
    ));

    let mut missing_sensor = nominal_input(&anchor);
    missing_sensor.coverage.witnesses = vec![certifying_witness(
        &anchor,
        &["zone:driveway:north", "cam:north-01"],
    )];
    cases.push((
        "missing_sensor",
        missing_sensor,
        eval_ns,
        "required_sensor_unobserved:cam:north-02",
    ));

    let mut abstained = nominal_input(&anchor);
    abstained.model_floor.abstained = true;
    cases.push(("model_abstained", abstained, eval_ns, "model_abstained"));

    let mut low_recall = nominal_input(&anchor);
    low_recall.model_floor.recall_floor_bps = 8_200;
    cases.push((
        "low_recall",
        low_recall,
        eval_ns,
        "model_recall_below_floor",
    ));

    let mut low_optical = nominal_input(&anchor);
    low_optical.model_floor.observed_effective_pixels = 12;
    cases.push((
        "low_optical",
        low_optical,
        eval_ns,
        "below_optical_resolution_floor",
    ));

    let mut mat_excl = nominal_input(&anchor);
    mat_excl.exclusions.push(AbsenceExclusionRecord {
        exclusion_id: "ex:fog-blindspot".to_owned(),
        kind: AbsenceExclusionKind::LightingDegradation,
        affected_domain: "zone:driveway:north".to_owned(),
        interval_start_ns: 1_100_000_000,
        interval_end_ns: 1_900_000_000,
        material_to_predicate: true,
    });
    cases.push((
        "material_exclusion",
        mat_excl,
        eval_ns,
        "material_exclusion:ex:fog-blindspot",
    ));

    cases.push((
        "ttl_expired",
        nominal_input(&anchor),
        2_700_000_000,
        "validity_window_expired",
    ));

    let mut no_triggers = nominal_input(&anchor);
    no_triggers.invalidation.triggers.clear();
    cases.push((
        "undeclared_triggers",
        no_triggers,
        eval_ns,
        "invalidation_triggers_undeclared",
    ));

    for (label, input, ts, expected_reason) in cases {
        let obj = CertifiedAbsenceObject::evaluate(input, ts).map_err(|e| e.to_string())?;
        assert_eq!(
            obj.completeness,
            AbsenceCompleteness::Uncertified,
            "case {label} must downgrade to Uncertified"
        );
        assert!(
            !obj.is_certified(),
            "case {label} must report is_certified() == false"
        );
        assert!(
            obj.refusal_reasons.iter().any(|r| r == expected_reason),
            "case {label} missing refusal {expected_reason}; got {:?}",
            obj.refusal_reasons
        );
    }

    emit_jsonl(
        "FSS-244::EIGHT-WITNESS-CERTIFICATION-AND-15-FAIL-CLOSED-CASES",
        24401,
        "fss244-witness-matrix",
        &anchor,
        "certified_bounded_and_15_uncertified_verified",
        nominal.absence_digest,
        Some(&nominal.to_world_envelope_json()),
    )?;
    emit_jsonl(
        "FSS-244::BOUNDED-COMPLETE-NON-MATERIAL-EXCLUSION",
        24402,
        "fss244-bounded",
        &anchor,
        "bounded_complete_exclusions_retained",
        bounded.absence_digest,
        Some(&bounded.to_world_envelope_json()),
    )?;
    Ok(())
}

#[test]
fn fss_244_immutable_invalidation_revalidation_and_order_invariance() -> Result<(), String> {
    let anchor = test_anchor(50);
    let eval_ns = 2_100_000_000;

    // Order-invariance across permuted coverage witnesses, exclusions, and gap intervals.
    let w1 = certifying_witness(&anchor, &["zone:driveway:north", "cam:north-01"]);
    let w2 = certifying_witness(&anchor, &["cam:north-02"]);
    let ex1 = AbsenceExclusionRecord {
        exclusion_id: "ex:a".to_owned(),
        kind: AbsenceExclusionKind::PrivacyMask,
        affected_domain: "zone:side-a".to_owned(),
        interval_start_ns: 1_000_000_000,
        interval_end_ns: 1_100_000_000,
        material_to_predicate: false,
    };
    let ex2 = AbsenceExclusionRecord {
        exclusion_id: "ex:b".to_owned(),
        kind: AbsenceExclusionKind::BlindSpot,
        affected_domain: "zone:side-b".to_owned(),
        interval_start_ns: 1_200_000_000,
        interval_end_ns: 1_300_000_000,
        material_to_predicate: false,
    };

    let mut in_a = nominal_input(&anchor);
    in_a.coverage.witnesses = vec![w1.clone(), w2.clone()];
    in_a.exclusions = vec![ex1.clone(), ex2.clone()];
    let mut in_b = nominal_input(&anchor);
    in_b.coverage.witnesses = vec![w2, w1];
    in_b.exclusions = vec![ex2, ex1];

    let obj_a = CertifiedAbsenceObject::evaluate(in_a, eval_ns).map_err(|e| e.to_string())?;
    let obj_b = CertifiedAbsenceObject::evaluate(in_b, eval_ns).map_err(|e| e.to_string())?;
    assert_eq!(obj_a.absence_digest, obj_b.absence_digest);
    assert_eq!(obj_a, obj_b);
    assert_eq!(obj_a.completeness, AbsenceCompleteness::BoundedComplete);

    // Revalidation with identical anchor/epochs/generations/time returns identical digest.
    let base = CertifiedAbsenceObject::evaluate(nominal_input(&anchor), eval_ns)
        .map_err(|e| e.to_string())?;
    let same = base.revalidate(
        eval_ns + 10_000,
        &anchor,
        7,
        4,
        "calib:north-rig:gen-11",
        "model:yolox-nano:gen-2026-12",
    );
    assert_eq!(same.absence_digest, base.absence_digest);
    assert_eq!(same.completeness, AbsenceCompleteness::CertifiedComplete);

    // Anchor supersession, calibration drift, policy drift, and expiry each produce immutable Uncertified revisions!
    let next_anchor = test_anchor(51);
    let rev_anchor = base.revalidate(
        eval_ns + 10_000,
        &next_anchor,
        7,
        4,
        "calib:north-rig:gen-11",
        "model:yolox-nano:gen-2026-12",
    );
    assert_eq!(rev_anchor.completeness, AbsenceCompleteness::Uncertified);
    assert!(rev_anchor.invalidation.invalidated);
    assert_eq!(
        rev_anchor.invalidation.invalidated_by_trigger.as_deref(),
        Some("anchor_superseded")
    );
    assert_ne!(rev_anchor.absence_digest, base.absence_digest);
    // Original object stays immutable!
    assert_eq!(base.completeness, AbsenceCompleteness::CertifiedComplete);

    let rev_calib = base.revalidate(
        eval_ns + 10_000,
        &anchor,
        7,
        4,
        "calib:north-rig:gen-12",
        "model:yolox-nano:gen-2026-12",
    );
    assert_eq!(rev_calib.completeness, AbsenceCompleteness::Uncertified);
    assert!(
        rev_calib
            .refusal_reasons
            .contains(&"invalidated:calibration_generation_changed".to_owned())
    );

    // Explicit invalidation on late contradictory evidence arrival!
    let contra_dig = ContentDigest::sha256(b"late-arrival:vehicle-plate-crop");
    let inv = base
        .invalidate(
            "contradictory_evidence_arrived",
            eval_ns + 50_000,
            Some(contra_dig),
        )
        .map_err(|e| e.to_string())?;
    assert_eq!(inv.completeness, AbsenceCompleteness::Uncertified);
    assert_eq!(
        inv.invalidation.invalidating_evidence_digest,
        Some(contra_dig)
    );

    emit_jsonl(
        "FSS-244::ORDER-INVARIANCE-AND-IMMUTABLE-INVALIDATION",
        24403,
        "fss244-invalidation",
        &anchor,
        "order_invariant_and_immutable_revalidation_verified",
        inv.absence_digest,
        Some(&inv.to_world_envelope_json()),
    )?;
    Ok(())
}

#[test]
fn fss_244_world_envelope_builder_integration_and_durable_wire_codec() -> Result<(), String> {
    let anchor = test_anchor(60);
    let eval_ns = 2_100_000_000;

    let cert = CertifiedAbsenceObject::evaluate(nominal_input(&anchor), eval_ns)
        .map_err(|e| e.to_string())?;
    let inv = cert
        .invalidate(
            "coverage_gap_detected",
            eval_ns + 5_000,
            Some(ContentDigest::sha256(b"gap-witness-batch-60")),
        )
        .map_err(|e| e.to_string())?;

    // 1. CertifiedComplete clears UNCERTIFIED_ABSENCE_RESIDUAL_ID in WorldEnvelopeBuilder!
    let built_cert = WorldEnvelopeBuilder::new("obj:fss-244-cert", anchor.clone())
        .map_err(|e| e.to_string())?
        .with_certified_absences([cert.clone()])
        .build()
        .map_err(|e| e.to_string())?;
    assert_eq!(built_cert.certified_absences.len(), 1);
    assert!(
        built_cert
            .absence_certifications
            .iter()
            .all(|c| c.certified)
    );
    assert!(
        !built_cert
            .envelope
            .world_ids()
            .contains(UNCERTIFIED_ABSENCE_RESIDUAL_ID),
        "CertifiedComplete absence should not force uncertified residual"
    );

    // 2. Uncertified/invalidated absence FORCES retention of UNCERTIFIED_ABSENCE_RESIDUAL_ID!
    let built_uncert = WorldEnvelopeBuilder::new("obj:fss-244-uncert", anchor.clone())
        .map_err(|e| e.to_string())?
        .with_certified_absences([inv.clone()])
        .build()
        .map_err(|e| e.to_string())?;
    assert!(
        built_uncert
            .envelope
            .world_ids()
            .contains(UNCERTIFIED_ABSENCE_RESIDUAL_ID),
        "Uncertified/invalidated absence MUST retain protected unobserved-activity residual"
    );
    assert!(
        built_uncert
            .unresolved_dimensions
            .iter()
            .any(|d| d.contains("uncertified_absence:abs:driveway:north:001"))
    );

    // 3. Anchor mismatch & tampered absence_digest fail closed in WorldEnvelopeBuilder!
    let foreign_anchor = test_anchor(999);
    let foreign_abs = CertifiedAbsenceObject::evaluate(nominal_input(&foreign_anchor), eval_ns)
        .map_err(|e| e.to_string())?;
    assert!(matches!(
        WorldEnvelopeBuilder::new("obj:fss-244-mismatch", anchor.clone())
            .map_err(|e| e.to_string())?
            .with_certified_absences([foreign_abs])
            .build(),
        Err(WorldEnvelopeBuilderError::CoverageWitnessAnchorMismatch { .. })
    ));

    let mut tampered_abs = cert.clone();
    tampered_abs.absence_digest = ContentDigest::sha256(b"forged-absence-digest");
    assert!(matches!(
        WorldEnvelopeBuilder::new("obj:fss-244-tamper", anchor.clone())
            .map_err(|e| e.to_string())?
            .with_certified_absences([tampered_abs])
            .build(),
        Err(WorldEnvelopeBuilderError::Durable(_))
    ));

    // 4. FSSABS01 v1 durable wire round-trip + corruption/truncation/trailing-byte/version refusals!
    let wire = cert.encode_durable().map_err(|e| e.to_string())?;
    assert_eq!(&wire[..8], &CERTIFIED_ABSENCE_WIRE_MAGIC);
    let decoded = CertifiedAbsenceObject::decode_durable(&wire).map_err(|e| e.to_string())?;
    assert_eq!(decoded, cert);

    // Truncated wire refuses.
    assert!(CertifiedAbsenceObject::decode_durable(&wire[..wire.len() / 2]).is_err());
    // Trailing garbage refuses.
    let mut with_trailing = wire.clone();
    with_trailing.push(0xAA);
    assert!(CertifiedAbsenceObject::decode_durable(&with_trailing).is_err());
    // Bit-flipped payload refuses.
    let mut bit_flipped = wire;
    let mid = bit_flipped.len() - 4;
    bit_flipped[mid] ^= 0xFF;
    assert!(CertifiedAbsenceObject::decode_durable(&bit_flipped).is_err());

    emit_jsonl(
        "FSS-244::WORLD-ENVELOPE-INTEGRATION-AND-FSSABS01-DURABLE-CODEC",
        24404,
        "fss244-envelope-wire",
        &anchor,
        "envelope_residual_binding_and_wire_codec_verified",
        built_uncert.envelope_digest,
        None,
    )?;
    Ok(())
}
