#![forbid(unsafe_code)]
//! End-to-end contract, property, metamorphic, crash/restart, and adversarial fault suite for
//! `FSS-121` (`fss-x4a.12.20` — Registered media pressure degradation ladder, `INV-040`).

use std::time::Instant;

use fss_core::media_kernel::{H264_CONTRACT, H265_CONTRACT, MJPEG_CONTRACT};
use fss_core::media_pressure::{
    AnalysisPolicyFloor, MEDIA_PRESSURE_DECISION_RECEIPT_DOMAIN,
    MEDIA_PRESSURE_LADDER_POLICY_DOMAIN, MediaDegradationRung, MediaPressureAuthority,
    MediaPressureDimension, MediaPressureEngineState, MediaPressureError,
    MediaPressureLadderEngine, MediaPressureLadderPolicy, MediaPressureOutcomeKind,
    MediaPressureRecoveryGuidance, MediaPressureTelemetry, MediaSchedulingLane, MediaWorkClass,
    ProtectedCustodyClass, WorkAdmissionDecision, evaluate_work_admission,
    reference_instantaneous_rung,
};
use fss_core::{
    Completeness, ContentDigest, DigestAlgorithm, Generation, KnowledgeState, ProvenanceClass,
    ResourcePressure, TimestampNs,
};

const REPRO_CMD: &str = "scripts/e2e/run.sh scripts/e2e/fss_121_media_pressure_ladder.sh";

fn emit_caplog(step: &str, start: Instant, expected_json: &str, observed_json: &str, digest: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{},\"digest\":\"{digest}\",\"expected\":{expected_json},\"observed\":{observed_json}}}",
        start.elapsed().as_millis(),
    );
}

fn make_authority(gen_val: u64, admin: bool, granted: bool) -> MediaPressureAuthority {
    MediaPressureAuthority {
        principal: "operator.media.ladder".to_owned(),
        capability: if admin {
            MediaPressureAuthority::CAP_ADMIN.to_owned()
        } else {
            MediaPressureAuthority::CAP_EVALUATE.to_owned()
        },
        contract_basis_digest: ContentDigest::sha256(b"fss-121-contract-basis-v1"),
        current_generation: Generation(gen_val),
        granted,
    }
}

fn base_telemetry(seq: u64, eval_ns: i128, peak_bps: u32) -> MediaPressureTelemetry {
    MediaPressureTelemetry {
        sequence: seq,
        evaluation_ns: TimestampNs(eval_ns),
        sample_timestamp_ns: TimestampNs(eval_ns.saturating_sub(50_000_000)),
        memory_buffer_bps: peak_bps,
        decode_queue_bps: peak_bps.saturating_sub(250),
        cpu_compute_bps: 1_500,
        thermal_bps: 2_000,
        local_spool_bps: 1_200,
        archive_backlog_bps: 800,
        accelerator_bps: Some(1_000),
        source_snapshot_digest: Some(ContentDigest::sha256(&seq.to_be_bytes())),
    }
}

#[test]
fn fss_121_ordered_six_rung_ladder_and_work_admission_matrix() {
    let start = Instant::now();
    let mut last_audit_digest = ContentDigest::sha256(b"");
    for contract in [&H264_CONTRACT, &H265_CONTRACT, &MJPEG_CONTRACT] {
        let policy =
            MediaPressureLadderPolicy::reference_for_contract("media-ladder-gen-1", contract)
                .expect("reference policy must validate across all three pure-Rust media kernels");
        let auth = make_authority(11, false, true);
        let mut engine =
            MediaPressureLadderEngine::new(policy.clone(), contract, 101, &auth).expect("engine");

        // Escalate step by step through every rung 0 -> 1 -> 2 -> 3 -> 4 -> 5 -> 6.
        let stages = [
            (
                1,
                2_000,
                MediaDegradationRung::Rung0Nominal,
                ResourcePressure::Nominal,
                KnowledgeState::Known,
                Completeness::Complete,
            ),
            (
                2,
                5_500,
                MediaDegradationRung::Rung1ReduceUiThumbnails,
                ResourcePressure::Elevated,
                KnowledgeState::Estimated,
                Completeness::Complete,
            ),
            (
                3,
                6_500,
                MediaDegradationRung::Rung2ReduceSemanticRefinement,
                ResourcePressure::Elevated,
                KnowledgeState::Estimated,
                Completeness::Complete,
            ),
            (
                4,
                7_500,
                MediaDegradationRung::Rung3ReduceAnalysisSampling,
                ResourcePressure::Constrained,
                KnowledgeState::Estimated,
                Completeness::Partial,
            ),
            (
                5,
                8_250,
                MediaDegradationRung::Rung4DelayNonUrgentArchive,
                ResourcePressure::Constrained,
                KnowledgeState::Estimated,
                Completeness::Partial,
            ),
            (
                6,
                9_000,
                MediaDegradationRung::Rung5RejectNewOptionalWork,
                ResourcePressure::Constrained,
                KnowledgeState::Estimated,
                Completeness::Partial,
            ),
            (
                7,
                9_500,
                MediaDegradationRung::Rung6MarkObservabilityDegraded,
                ResourcePressure::Critical,
                KnowledgeState::NotObservable,
                Completeness::Partial,
            ),
        ];

        for (seq, bps, expected_rung, expected_pressure, expected_kstate, expected_completeness) in
            stages
        {
            let reading = base_telemetry(seq, i128::from(seq) * 1_000_000_000, bps);
            let receipt = engine
                .evaluate_telemetry(&auth, &reading, || false)
                .expect("valid evaluation");

            assert_eq!(receipt.active_rung, expected_rung);
            assert_eq!(receipt.resource_pressure, expected_pressure);
            assert_eq!(receipt.knowledge_state, expected_kstate);
            assert_eq!(receipt.provenance_class, ProvenanceClass::Derived);
            assert_eq!(receipt.completeness, expected_completeness);
            assert_eq!(
                receipt.cumulative_active_measures.len(),
                usize::from(expected_rung.level())
            );
            assert!(!receipt.may_claim_source_evidence());
            assert!(!receipt.grants_effect_authority());
            assert!(!receipt.certifies_physical_absence());
            assert!(!receipt.may_drop_protected_class());

            // Verify INV-040: ALL 5 protected custody classes MUST be admitted in EVERY lane at EVERY rung!
            for protected in ProtectedCustodyClass::ALL {
                for lane in [
                    MediaSchedulingLane::CriticalCapture,
                    MediaSchedulingLane::Interactive,
                    MediaSchedulingLane::Incident,
                    MediaSchedulingLane::Durability,
                    MediaSchedulingLane::Background,
                    MediaSchedulingLane::Qualification,
                ] {
                    let decision = engine
                        .admit_work(&auth, lane, MediaWorkClass::Protected(protected))
                        .expect("protected work admission");
                    assert_eq!(
                        decision,
                        WorkAdmissionDecision::MustAdmitProtected { class: protected }
                    );
                    assert!(decision.is_admitted());
                }
            }

            // CriticalCapture lane is never starved by derived work.
            let capture_decision = engine
                .admit_work(
                    &auth,
                    MediaSchedulingLane::CriticalCapture,
                    MediaWorkClass::RoutineAnalysisSampling,
                )
                .expect("critical capture admission");
            assert_eq!(capture_decision, WorkAdmissionDecision::AdmitFullFidelity);

            // Verify registered rung-specific behavior against owner policy floor.
            let ui = engine
                .admit_work(
                    &auth,
                    MediaSchedulingLane::Interactive,
                    MediaWorkClass::OptionalUiThumbnail,
                )
                .expect("ui admit");
            let refine = engine
                .admit_work(
                    &auth,
                    MediaSchedulingLane::Background,
                    MediaWorkClass::ExpensiveSemanticRefinement,
                )
                .expect("refine admit");
            let analysis = engine
                .admit_work(
                    &auth,
                    MediaSchedulingLane::Interactive,
                    MediaWorkClass::RoutineAnalysisSampling,
                )
                .expect("analysis admit");
            let archive = engine
                .admit_work(
                    &auth,
                    MediaSchedulingLane::Durability,
                    MediaWorkClass::NonUrgentArchiveReplication,
                )
                .expect("archive admit");
            let optional = engine
                .admit_work(
                    &auth,
                    MediaSchedulingLane::Interactive,
                    MediaWorkClass::NewOptionalWork,
                )
                .expect("optional admit");

            match expected_rung {
                MediaDegradationRung::Rung0Nominal => {
                    assert_eq!(ui, WorkAdmissionDecision::AdmitFullFidelity);
                    assert_eq!(refine, WorkAdmissionDecision::AdmitFullFidelity);
                    assert_eq!(analysis, WorkAdmissionDecision::AdmitFullFidelity);
                    assert_eq!(archive, WorkAdmissionDecision::AdmitFullFidelity);
                    assert_eq!(optional, WorkAdmissionDecision::AdmitFullFidelity);
                    assert!(receipt.observability_witness.is_none());
                }
                MediaDegradationRung::Rung1ReduceUiThumbnails => {
                    assert!(matches!(
                        ui,
                        WorkAdmissionDecision::AdmitDegraded { effective_rate_bps, .. }
                        if effective_rate_bps == policy.policy_floor.degraded_ui_refresh_bps
                    ));
                    assert_eq!(refine, WorkAdmissionDecision::AdmitFullFidelity);
                }
                MediaDegradationRung::Rung2ReduceSemanticRefinement => {
                    assert!(matches!(
                        refine,
                        WorkAdmissionDecision::AdmitDegraded { .. }
                    ));
                    assert_eq!(analysis, WorkAdmissionDecision::AdmitFullFidelity);
                }
                MediaDegradationRung::Rung3ReduceAnalysisSampling => {
                    assert!(matches!(
                        analysis,
                        WorkAdmissionDecision::AdmitDegraded {
                            effective_rate_bps,
                            effective_resolution_bps,
                            ..
                        } if effective_rate_bps >= policy.policy_floor.min_analysis_sample_bps
                            && effective_resolution_bps >= policy.policy_floor.min_analysis_resolution_bps
                    ));
                    assert_eq!(archive, WorkAdmissionDecision::AdmitFullFidelity);
                }
                MediaDegradationRung::Rung4DelayNonUrgentArchive => {
                    assert_eq!(
                        archive,
                        WorkAdmissionDecision::DeferPreservingLocalSpool {
                            governing_rung: MediaDegradationRung::Rung4DelayNonUrgentArchive
                        }
                    );
                    assert_eq!(optional, WorkAdmissionDecision::AdmitFullFidelity);
                }
                MediaDegradationRung::Rung5RejectNewOptionalWork => {
                    assert_eq!(
                        optional,
                        WorkAdmissionDecision::RejectUnderPressure {
                            governing_rung: MediaDegradationRung::Rung5RejectNewOptionalWork,
                            guidance: MediaPressureRecoveryGuidance::WaitForPressureRecovery
                        }
                    );
                    assert!(matches!(
                        ui,
                        WorkAdmissionDecision::RejectUnderPressure { .. }
                    ));
                }
                MediaDegradationRung::Rung6MarkObservabilityDegraded => {
                    let witness = receipt
                        .observability_witness
                        .as_ref()
                        .expect("rung 6 must emit explicit ObservabilityDegradationWitness");
                    assert!(!witness.certifies_physical_absence());
                    assert!(
                        witness
                            .invalidated_negative_claims
                            .contains("absence_of_scene_event")
                    );
                    // Analysis floor still upheld even at Rung 6!
                    assert!(matches!(
                        analysis,
                        WorkAdmissionDecision::AdmitDegraded {
                            effective_rate_bps,
                            ..
                        } if effective_rate_bps == policy.policy_floor.min_analysis_sample_bps
                    ));
                }
            }

            let line = receipt.to_jsonl_line("ordered_six_rung_ladder", REPRO_CMD);
            assert!(line.contains(MEDIA_PRESSURE_DECISION_RECEIPT_DOMAIN));
            assert!(!line.contains("secret"));
            assert!(!line.contains("password"));
            assert!(!line.contains("token"));
            println!("{line}");
        }

        let audit = engine.drain(&auth).expect("clean drain");
        assert_eq!(audit.terminal_state, MediaPressureEngineState::Drained);
        assert_eq!(
            audit.max_rung_reached,
            MediaDegradationRung::Rung6MarkObservabilityDegraded
        );
        assert_eq!(audit.evaluations_committed, 7);
        assert_eq!(audit.escalation_transitions, 6);
        assert_eq!(audit.protected_admissions_preserved, 7 * 5 * 6);
        assert!(!audit.may_claim_source_evidence());
        assert!(!audit.grants_effect_authority());
        assert_eq!(audit.audit_digest(), audit.audit_digest());
        last_audit_digest = audit.audit_digest();
    }
    emit_caplog(
        "fss_121_ordered_six_rung_ladder_and_work_admission_matrix",
        start,
        "{\"kernels\":3,\"rungs\":7,\"protected_classes_preserved\":210}",
        "{\"kernels\":3,\"rungs\":7,\"protected_classes_preserved\":210}",
        &last_audit_digest.to_text(),
    );
}

#[test]
fn fss_121_hysteresis_dwell_and_metamorphic_monotonicity() {
    let start = Instant::now();
    let policy =
        MediaPressureLadderPolicy::reference_for_contract("media-ladder-prop-1", &H264_CONTRACT)
            .expect("policy");
    assert_eq!(
        MEDIA_PRESSURE_LADDER_POLICY_DOMAIN,
        "fss.media_pressure_ladder_policy.v1"
    );

    // Deterministic xorshift64 property + metamorphic campaign (128 cases).
    let mut seed: u64 = 0x5EED_F551_2100_0001;
    let mut next_u32 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed as u32) % 10_001
    };

    for idx in 1..=128u64 {
        let a_mem = next_u32();
        let a_dec = next_u32();
        let a_cpu = next_u32();
        let a_thm = next_u32();
        let a_spl = next_u32();
        let a_arc = next_u32();
        let a_acc = next_u32();

        let eval_ns = 100_000_000_000i128 + i128::from(idx) * 1_000_000_000;
        let t_a = MediaPressureTelemetry {
            sequence: idx,
            evaluation_ns: TimestampNs(eval_ns),
            sample_timestamp_ns: TimestampNs(eval_ns - 20_000_000),
            memory_buffer_bps: a_mem,
            decode_queue_bps: a_dec,
            cpu_compute_bps: a_cpu,
            thermal_bps: a_thm,
            local_spool_bps: a_spl,
            archive_backlog_bps: a_arc,
            accelerator_bps: Some(a_acc),
            source_snapshot_digest: None,
        };

        // Construct coordinate-wise dominating sample t_b >= t_a with age_b >= age_a.
        let t_b = MediaPressureTelemetry {
            sequence: idx,
            evaluation_ns: TimestampNs(eval_ns),
            sample_timestamp_ns: TimestampNs(eval_ns - 50_000_000),
            memory_buffer_bps: a_mem.saturating_add(500).min(10_000),
            decode_queue_bps: a_dec.saturating_add(500).min(10_000),
            cpu_compute_bps: a_cpu.saturating_add(500).min(10_000),
            thermal_bps: a_thm.saturating_add(500).min(10_000),
            local_spool_bps: a_spl.saturating_add(500).min(10_000),
            archive_backlog_bps: a_arc.saturating_add(500).min(10_000),
            accelerator_bps: Some(a_acc.saturating_add(500).min(10_000)),
            source_snapshot_digest: None,
        };

        // Metamorphic relation 1: coordinate-wise dominance implies rung_b >= rung_a.
        let (rung_a, _, _) = reference_instantaneous_rung(&policy, &t_a);
        let (rung_b, _, _) = reference_instantaneous_rung(&policy, &t_b);
        assert!(
            rung_b >= rung_a,
            "monotonicity violated at seed step {idx}: {rung_b:?} < {rung_a:?}"
        );

        // Metamorphic relation 2: permuting identical dimension channels yields identical rung.
        let t_perm = MediaPressureTelemetry {
            memory_buffer_bps: a_arc,
            decode_queue_bps: a_spl,
            cpu_compute_bps: a_thm,
            thermal_bps: a_cpu,
            local_spool_bps: a_dec,
            archive_backlog_bps: a_mem,
            ..t_a
        };
        let (rung_perm, _, _) = reference_instantaneous_rung(&policy, &t_perm);
        assert_eq!(rung_perm, rung_a);

        // Metamorphic relation 3: absent accelerator (DEP-INV-009) never lowers the rung.
        let t_no_acc = MediaPressureTelemetry {
            accelerator_bps: None,
            ..t_a
        };
        let (rung_no_acc, triggers_no_acc, _) = reference_instantaneous_rung(&policy, &t_no_acc);
        assert!(rung_no_acc >= MediaDegradationRung::Rung2ReduceSemanticRefinement);
        assert!(triggers_no_acc.contains(&MediaPressureDimension::AcceleratorAvailability));

        // Protected classes unconditionally admitted for every produced rung.
        for protected in ProtectedCustodyClass::ALL {
            assert_eq!(
                evaluate_work_admission(
                    &policy,
                    rung_a,
                    MediaSchedulingLane::Background,
                    MediaWorkClass::Protected(protected),
                ),
                WorkAdmissionDecision::MustAdmitProtected { class: protected }
            );
        }
    }

    // Verify anti-flapping hysteresis & gradual 1-rung-at-a-time recovery from Rung 6 -> Rung 0.
    let auth = make_authority(21, false, true);
    let mut engine =
        MediaPressureLadderEngine::new(policy.clone(), &H264_CONTRACT, 202, &auth).expect("engine");
    let mut seq = 1u64;
    let mut ts = 10_000_000_000i128;

    // Jump directly to Rung 6.
    let r = engine
        .evaluate_telemetry(&auth, &base_telemetry(seq, ts, 9_700), || false)
        .expect("jump to rung 6");
    assert_eq!(
        r.active_rung,
        MediaDegradationRung::Rung6MarkObservabilityDegraded
    );
    assert_eq!(r.newly_engaged_rungs.len(), 6);

    // Oscillating reading inside hysteresis band (9_100 bps is < 9_500 escalation, > 9_000 deesc):
    // MUST stay at Rung 6 with dwell=0 (no flapping!).
    for _ in 0..4 {
        seq += 1;
        ts += 500_000_000;
        let rec = engine
            .evaluate_telemetry(&auth, &base_telemetry(seq, ts, 9_100), || false)
            .expect("hysteresis hold");
        assert_eq!(
            rec.active_rung,
            MediaDegradationRung::Rung6MarkObservabilityDegraded
        );
        assert_eq!(rec.recovery_dwell_count, 0);
    }

    // Sustained nominal readings (1_000 bps) step down strictly ONE rung every 2 readings: 6->5->4->3->2->1->0.
    let expected_descent = [
        MediaDegradationRung::Rung5RejectNewOptionalWork,
        MediaDegradationRung::Rung4DelayNonUrgentArchive,
        MediaDegradationRung::Rung3ReduceAnalysisSampling,
        MediaDegradationRung::Rung2ReduceSemanticRefinement,
        MediaDegradationRung::Rung1ReduceUiThumbnails,
        MediaDegradationRung::Rung0Nominal,
    ];
    for target in expected_descent {
        seq += 1;
        ts += 500_000_000;
        let dwell1 = engine
            .evaluate_telemetry(&auth, &base_telemetry(seq, ts, 1_000), || false)
            .expect("dwell 1");
        assert_eq!(dwell1.recovery_dwell_count, 1);

        seq += 1;
        ts += 500_000_000;
        let step_down = engine
            .evaluate_telemetry(&auth, &base_telemetry(seq, ts, 1_000), || false)
            .expect("step down");
        assert_eq!(step_down.active_rung, target);
        assert_eq!(step_down.recovery_dwell_count, 0);
    }
    let audit = engine.drain(&auth).expect("drain");
    assert_eq!(audit.escalation_transitions, 1);
    assert_eq!(audit.recovery_transitions, 6);
    assert_eq!(audit.final_rung, MediaDegradationRung::Rung0Nominal);
    emit_caplog(
        "fss_121_hysteresis_dwell_and_metamorphic_monotonicity",
        start,
        "{\"seeds\":128,\"escalations\":1,\"recoveries\":6,\"final_rung\":\"rung_0_nominal\"}",
        &format!(
            "{{\"seeds\":128,\"escalations\":{},\"recoveries\":{},\"final_rung\":\"{}\"}}",
            audit.escalation_transitions,
            audit.recovery_transitions,
            audit.final_rung.as_str(),
        ),
        &audit.audit_digest().to_text(),
    );
}

#[test]
fn fss_121_faults_malformed_duplicate_reorder_clock_stale_cancel_crash_restart() {
    let start = Instant::now();
    let mut policy =
        MediaPressureLadderPolicy::reference_for_contract("media-ladder-fault-1", &MJPEG_CONTRACT)
            .expect("policy");
    policy.max_evaluations_per_lease = 6;
    let eval_auth = make_authority(33, false, true);
    let admin_auth = make_authority(33, true, true);

    // 1. Policy validation refuses dropping protected custody or non-monotone thresholds.
    let mut bad_floor = policy.clone();
    bad_floor.policy_floor = AnalysisPolicyFloor {
        preserve_local_spool_always: false,
        ..AnalysisPolicyFloor::reference_default()
    };
    assert_eq!(
        bad_floor.validate(&MJPEG_CONTRACT),
        Err(MediaPressureError::ProtectedClassShedForbidden {
            class: ProtectedCustodyClass::SourceEvidenceCustody
        })
    );
    let mut non_mono = policy.clone();
    non_mono.escalation_bps = [5_500, 6_500, 6_500, 8_000, 9_000, 9_500];
    assert_eq!(
        non_mono.validate(&MJPEG_CONTRACT),
        Err(MediaPressureError::InvalidPolicy {
            field: "escalation_bps"
        })
    );

    // 2. Unauthorized / revoked / lab-digest refusal on engine creation.
    let revoked_auth = make_authority(33, false, false);
    assert_eq!(
        MediaPressureLadderEngine::new(policy.clone(), &MJPEG_CONTRACT, 303, &revoked_auth)
            .unwrap_err(),
        MediaPressureError::Unauthorized
    );
    let mut lab_auth = eval_auth.clone();
    lab_auth.contract_basis_digest =
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, [0xAB; 32]);
    assert_eq!(
        MediaPressureLadderEngine::new(policy.clone(), &MJPEG_CONTRACT, 303, &lab_auth)
            .unwrap_err(),
        MediaPressureError::LaboratoryDigestRefused
    );

    let mut engine =
        MediaPressureLadderEngine::new(policy.clone(), &MJPEG_CONTRACT, 303, &eval_auth)
            .expect("engine");

    // 3. Malformed telemetry & laboratory snapshot digest fail closed without mutating state.
    let mut bad_bps = base_telemetry(1, 5_000_000_000, 10_001);
    assert_eq!(
        engine.evaluate_telemetry(&eval_auth, &bad_bps, || false),
        Err(MediaPressureError::MalformedTelemetry {
            field: "memory_buffer_bps"
        })
    );
    bad_bps.memory_buffer_bps = 3_000;
    bad_bps.source_snapshot_digest = Some(ContentDigest::new_laboratory(
        DigestAlgorithm::Sha256,
        [0x42; 32],
    ));
    assert_eq!(
        engine.evaluate_telemetry(&eval_auth, &bad_bps, || false),
        Err(MediaPressureError::LaboratoryDigestRefused)
    );
    let mut future_sample = base_telemetry(1, 5_000_000_000, 3_000);
    future_sample.sample_timestamp_ns = TimestampNs(5_000_000_001);
    assert_eq!(
        engine.evaluate_telemetry(&eval_auth, &future_sample, || false),
        Err(MediaPressureError::MalformedTelemetry {
            field: "sample_timestamp_ns"
        })
    );

    // 4. Commit sequence 1 at Rung 3, then test exact idempotent replay AND idempotency conflict.
    let s1 = base_telemetry(1, 10_000_000_000, 7_600);
    let r1 = engine
        .evaluate_telemetry(&eval_auth, &s1, || false)
        .expect("seq 1");
    assert_eq!(
        r1.active_rung,
        MediaDegradationRung::Rung3ReduceAnalysisSampling
    );
    assert!(!r1.replayed_idempotent);

    let replay = engine
        .evaluate_telemetry(&eval_auth, &s1, || false)
        .expect("exact duplicate replay");
    assert!(replay.replayed_idempotent);
    assert_eq!(replay.active_rung, r1.active_rung);
    assert_eq!(replay.telemetry_digest, r1.telemetry_digest);

    let s1_conflict = base_telemetry(1, 10_000_000_000, 8_900);
    assert_eq!(
        engine.evaluate_telemetry(&eval_auth, &s1_conflict, || false),
        Err(MediaPressureError::IdempotencyConflict { sequence: 1 })
    );

    // 5. Reordered/skipped sequence and clock regression fail closed without mutating state.
    assert_eq!(
        engine.evaluate_telemetry(
            &eval_auth,
            &base_telemetry(3, 11_000_000_000, 2_000),
            || false
        ),
        Err(MediaPressureError::OutOfOrderSequence {
            expected: 2,
            observed: 3
        })
    );
    assert_eq!(
        engine.evaluate_telemetry(&eval_auth, &base_telemetry(2, 9_999_999_999, 2_000), || {
            false
        }),
        Err(MediaPressureError::ClockRegression {
            previous: TimestampNs(10_000_000_000),
            observed: TimestampNs(9_999_999_999)
        })
    );

    // 6. Stale generation & incompatible contract basis fail closed.
    let stale_auth = make_authority(34, false, true);
    let err_stale = engine
        .evaluate_telemetry(
            &stale_auth,
            &base_telemetry(2, 11_000_000_000, 2_000),
            || false,
        )
        .unwrap_err();
    assert_eq!(
        err_stale.outcome_kind(),
        MediaPressureOutcomeKind::StaleGeneration
    );
    assert_eq!(
        err_stale.recovery_guidance(),
        MediaPressureRecoveryGuidance::RebaseGeneration
    );

    let mut wrong_basis = eval_auth.clone();
    wrong_basis.contract_basis_digest = ContentDigest::sha256(b"other-basis");
    assert_eq!(
        engine.evaluate_telemetry(
            &wrong_basis,
            &base_telemetry(2, 11_000_000_000, 2_000),
            || false
        ),
        Err(MediaPressureError::IncompatibleContract {
            field: "contract_basis_digest"
        })
    );

    // 7. Stale telemetry NEVER relaxes Rung 3; prolonged staleness escalates fail-closed to Rung 6!
    let mut stale_low = base_telemetry(2, 15_000_000_000, 1_000);
    stale_low.sample_timestamp_ns = TimestampNs(12_000_000_000); // 3s old > 2s max_telemetry_age_ns
    let r2 = engine
        .evaluate_telemetry(&eval_auth, &stale_low, || false)
        .expect("stale low reading");
    assert_eq!(
        r2.active_rung,
        MediaDegradationRung::Rung3ReduceAnalysisSampling
    );
    assert_eq!(r2.knowledge_state, KnowledgeState::Stale);
    assert!(
        r2.triggering_dimensions
            .contains(&MediaPressureDimension::TelemetryFreshness)
    );

    let mut very_stale = base_telemetry(3, 25_000_000_000, 500);
    very_stale.sample_timestamp_ns = TimestampNs(12_000_000_000); // 13s old >= 10s fail-closed!
    let r3 = engine
        .evaluate_telemetry(&eval_auth, &very_stale, || false)
        .expect("prolonged stale reading");
    assert_eq!(
        r3.active_rung,
        MediaDegradationRung::Rung6MarkObservabilityDegraded
    );
    assert_eq!(r3.knowledge_state, KnowledgeState::Stale);
    assert!(r3.observability_witness.is_some());

    // 8. Crash/restart checkpoint preservation & tampered checkpoint refusal.
    let cp = engine.export_checkpoint();
    let mut tampered_cp = cp.clone();
    tampered_cp.active_rung = MediaDegradationRung::Rung0Nominal;
    assert_eq!(
        MediaPressureLadderEngine::restore_from_checkpoint(
            policy.clone(),
            &MJPEG_CONTRACT,
            &eval_auth,
            &tampered_cp,
        )
        .unwrap_err(),
        MediaPressureError::CorruptCheckpoint
    );

    let mut restored = MediaPressureLadderEngine::restore_from_checkpoint(
        policy.clone(),
        &MJPEG_CONTRACT,
        &eval_auth,
        &cp,
    )
    .expect("checkpoint restore");
    let s4 = base_telemetry(4, 26_000_000_000, 1_000);
    let r4_orig = engine
        .evaluate_telemetry(&eval_auth, &s4, || false)
        .expect("orig s4");
    let r4_rest = restored
        .evaluate_telemetry(&eval_auth, &s4, || false)
        .expect("rest s4");
    assert_eq!(r4_orig.receipt_digest(), r4_rest.receipt_digest());

    // 9. Lease budget exhaustion (max_evaluations_per_lease == 6).
    engine
        .evaluate_telemetry(
            &eval_auth,
            &base_telemetry(5, 27_000_000_000, 1_000),
            || false,
        )
        .expect("seq 5");
    engine
        .evaluate_telemetry(
            &eval_auth,
            &base_telemetry(6, 28_000_000_000, 1_000),
            || false,
        )
        .expect("seq 6");
    let budget_err = engine
        .evaluate_telemetry(
            &eval_auth,
            &base_telemetry(7, 29_000_000_000, 1_000),
            || false,
        )
        .unwrap_err();
    assert_eq!(
        budget_err,
        MediaPressureError::BudgetExhausted { max_evaluations: 6 }
    );
    assert_eq!(
        budget_err.outcome_kind(),
        MediaPressureOutcomeKind::BudgetExhausted
    );

    // 10. Cooperative cancellation -> cancelled drain -> post-drain refusal.
    let mut cancel_engine =
        MediaPressureLadderEngine::new(policy.clone(), &MJPEG_CONTRACT, 304, &eval_auth)
            .expect("cancel engine");
    let cancel_err = cancel_engine
        .evaluate_telemetry(
            &eval_auth,
            &base_telemetry(1, 30_000_000_000, 4_000),
            || true,
        )
        .unwrap_err();
    assert_eq!(cancel_err, MediaPressureError::Cancelled);
    assert_eq!(cancel_engine.state(), MediaPressureEngineState::Cancelled);
    let cancelled_audit = cancel_engine.drain(&eval_auth).expect("drain after cancel");
    assert_eq!(
        cancelled_audit.terminal_state,
        MediaPressureEngineState::Cancelled
    );
    assert_eq!(
        cancel_engine.drain(&eval_auth),
        Err(MediaPressureError::AlreadyDrained)
    );

    // 11. Indeterminate & permanent Quarantine require admin capability and fence all further ops.
    let mut fence_engine =
        MediaPressureLadderEngine::new(policy, &MJPEG_CONTRACT, 305, &eval_auth).expect("fence");
    assert_eq!(
        fence_engine.mark_indeterminate(&eval_auth),
        Err(MediaPressureError::Unauthorized)
    );
    fence_engine
        .mark_indeterminate(&admin_auth)
        .expect("indeterminate");
    assert_eq!(
        fence_engine.evaluate_telemetry(
            &eval_auth,
            &base_telemetry(1, 31_000_000_000, 1_000),
            || false
        ),
        Err(MediaPressureError::Indeterminate)
    );
    assert_eq!(
        fence_engine.quarantine(&eval_auth),
        Err(MediaPressureError::Unauthorized)
    );
    fence_engine.quarantine(&admin_auth).expect("quarantine");
    assert_eq!(fence_engine.state(), MediaPressureEngineState::Quarantined);
    assert_eq!(
        fence_engine.mark_indeterminate(&admin_auth),
        Err(MediaPressureError::Quarantined)
    );
    assert_eq!(
        fence_engine.drain(&eval_auth),
        Err(MediaPressureError::Quarantined)
    );
    emit_caplog(
        "fss_121_faults_malformed_duplicate_reorder_clock_stale_cancel_crash_restart",
        start,
        "{\"fault_classes_verified\":11,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
        "{\"fault_classes_verified\":11,\"checkpoint_parity\":true,\"quarantine_fenced\":true}",
        &cancelled_audit.audit_digest().to_text(),
    );
}
