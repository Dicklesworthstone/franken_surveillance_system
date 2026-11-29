#![forbid(unsafe_code)]

//! Primary work completion is distinct from the workers' shutdown obligation.

use fss_runtime::cancellation::{CancelOutcome, CancellationLifecycle, DrainStep};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn natural_completion_requests_drain_and_waits_for_every_worker() -> TestResult {
    let mut lifecycle = CancellationLifecycle::new(
        ["receive-worker".to_string(), "archive-worker".to_string()],
        50,
    );
    lifecycle.work_completed();
    assert!(lifecycle.is_requested());
    assert_eq!(lifecycle.primary_outcome(), Some(&CancelOutcome::Completed));
    assert_eq!(lifecycle.outcome(), None);
    assert_eq!(lifecycle.drive(99), DrainStep::NotDraining);

    lifecycle.begin_drain(100);
    assert_eq!(
        lifecycle.drive(101),
        DrainStep::Pending(vec!["archive-worker".into(), "receive-worker".into()])
    );
    lifecycle.worker_done("receive-worker")?;
    assert_eq!(lifecycle.outcome(), None);
    assert_eq!(
        lifecycle.drive(102),
        DrainStep::Pending(vec!["archive-worker".into()])
    );
    lifecycle.worker_done("archive-worker")?;
    assert_eq!(lifecycle.outcome(), Some(&CancelOutcome::Completed));
    assert_eq!(
        lifecycle.drive(103),
        DrainStep::Finalized(CancelOutcome::Completed)
    );
    Ok(())
}

#[test]
fn failure_before_cancellation_retains_its_reason_until_workers_end() -> TestResult {
    let mut lifecycle = CancellationLifecycle::new(
        ["capture-worker".to_string(), "flush-worker".to_string()],
        100,
    );
    let failure = CancelOutcome::Failed {
        reason: "capture source disconnected".into(),
    };
    lifecycle.work_failed("capture source disconnected");
    assert!(lifecycle.is_requested());
    assert_eq!(lifecycle.primary_outcome(), Some(&failure));
    assert_eq!(lifecycle.outcome(), None);
    lifecycle.begin_drain(20);
    lifecycle.worker_done("capture-worker")?;
    assert_eq!(
        lifecycle.drive(21),
        DrainStep::Pending(vec!["flush-worker".into()])
    );
    assert_eq!(lifecycle.outcome(), None);
    lifecycle.worker_done("flush-worker")?;
    assert_eq!(lifecycle.outcome(), Some(&failure));
    assert_eq!(lifecycle.drive(22), DrainStep::Finalized(failure));
    Ok(())
}

#[test]
fn primary_reports_during_requested_or_active_drain_preserve_their_classification() -> TestResult {
    for already_draining in [false, true] {
        for failed in [false, true] {
            let mut lifecycle = CancellationLifecycle::new(["worker".to_string()], 10);
            lifecycle.request(1);
            if already_draining {
                lifecycle.begin_drain(2);
            }
            let expected = if failed {
                lifecycle.work_failed("primary fault");
                CancelOutcome::Failed {
                    reason: "primary fault".into(),
                }
            } else {
                lifecycle.work_completed();
                CancelOutcome::Completed
            };
            assert_eq!(lifecycle.outcome(), None);
            assert_eq!(lifecycle.primary_outcome(), Some(&expected));
            lifecycle.begin_drain(3);
            assert_eq!(
                lifecycle.drive(4),
                DrainStep::Pending(vec!["worker".into()])
            );
            lifecycle.worker_done("worker")?;
            assert_eq!(lifecycle.outcome(), Some(&expected));
        }
    }
    Ok(())
}

#[test]
fn completion_and_later_faults_cannot_erase_the_first_failure() -> TestResult {
    let mut lifecycle = CancellationLifecycle::new(["worker".to_string()], 10);
    lifecycle.work_failed("primary storage failure");
    lifecycle.begin_drain(10);
    lifecycle.work_completed();
    lifecycle.work_failed("secondary shutdown failure");
    let expected = CancelOutcome::Failed {
        reason: "primary storage failure".into(),
    };
    assert_eq!(lifecycle.primary_outcome(), Some(&expected));
    assert_eq!(lifecycle.outcome(), None);
    lifecycle.worker_done("worker")?;
    assert_eq!(lifecycle.outcome(), Some(&expected));
    lifecycle.work_completed();
    assert_eq!(lifecycle.outcome(), Some(&expected));
    Ok(())
}

#[test]
fn failure_while_completed_work_is_still_draining_prevents_clean_success() -> TestResult {
    let mut lifecycle = CancellationLifecycle::new(["flush-worker".to_string()], 10);
    lifecycle.work_completed();
    lifecycle.begin_drain(10);
    lifecycle.work_failed("archive flush failed");
    assert_eq!(lifecycle.outcome(), None);
    lifecycle.worker_done("flush-worker")?;
    let failure = CancelOutcome::Failed {
        reason: "archive flush failed".into(),
    };
    assert_eq!(lifecycle.outcome(), Some(&failure));
    assert!(
        !lifecycle
            .outcome()
            .is_some_and(CancelOutcome::is_terminal_clean)
    );
    Ok(())
}

#[test]
fn drain_timeout_preserves_primary_result_and_exact_stranded_workers() -> TestResult {
    for failed in [false, true] {
        let mut lifecycle = CancellationLifecycle::new(
            [
                "z-stuck-worker".to_string(),
                "already-ended-worker".to_string(),
                "a-stuck-worker".to_string(),
            ],
            10,
        );
        let primary = if failed {
            lifecycle.work_failed("source failure");
            CancelOutcome::Failed {
                reason: "source failure".into(),
            }
        } else {
            lifecycle.work_completed();
            CancelOutcome::Completed
        };
        lifecycle.begin_drain(100);
        lifecycle.worker_done("already-ended-worker")?;
        assert_eq!(
            lifecycle.drive(109),
            DrainStep::Pending(vec!["a-stuck-worker".into(), "z-stuck-worker".into()])
        );
        let timed_out = lifecycle.drive(110);
        let DrainStep::Finalized(CancelOutcome::Indeterminate { reason }) = &timed_out else {
            return Err(format!("expected worker uncertainty, got {timed_out:?}").into());
        };
        assert!(reason.contains("2 worker(s)"), "{reason}");
        assert!(reason.contains("a-stuck-worker,z-stuck-worker"), "{reason}");
        assert!(!reason.contains("already-ended-worker"), "{reason}");
        assert_eq!(lifecycle.primary_outcome(), Some(&primary));

        // Late acknowledgments and primary reports cannot retroactively turn
        // a timed-out shutdown receipt into a clean terminal outcome.
        lifecycle.worker_done("a-stuck-worker")?;
        lifecycle.worker_done("z-stuck-worker")?;
        lifecycle.work_completed();
        lifecycle.work_failed("late report");
        assert_eq!(lifecycle.drive(111), timed_out);
        assert_eq!(lifecycle.primary_outcome(), Some(&primary));
    }
    Ok(())
}

#[test]
fn repeat_requests_and_primary_reports_cannot_extend_an_existing_drain_window() {
    let mut lifecycle = CancellationLifecycle::new(["worker".to_string()], 10);
    lifecycle.request(10);
    lifecycle.begin_drain(20);
    lifecycle.work_completed();
    lifecycle.request(25);
    lifecycle.begin_drain(26);
    lifecycle.work_completed();
    assert_eq!(
        lifecycle.drive(29),
        DrainStep::Pending(vec!["worker".into()])
    );
    assert!(matches!(
        lifecycle.drive(30),
        DrainStep::Finalized(CancelOutcome::Indeterminate { .. })
    ));
    assert_eq!(lifecycle.primary_outcome(), Some(&CancelOutcome::Completed));
}

#[test]
fn zero_grace_does_not_wait_beyond_the_observed_drain_start() {
    let mut lifecycle = CancellationLifecycle::new(["worker".to_string()], 0);
    lifecycle.work_completed();
    lifecycle.begin_drain(100);
    assert_eq!(
        lifecycle.drive(99),
        DrainStep::Pending(vec!["worker".into()])
    );
    assert!(matches!(
        lifecycle.drive(100),
        DrainStep::Finalized(CancelOutcome::Indeterminate { .. })
    ));
}

#[test]
fn empty_or_already_ended_worker_sets_allow_immediate_primary_settlement() -> TestResult {
    for previously_registered in [false, true] {
        for failed in [false, true] {
            let workers = if previously_registered {
                vec!["worker".to_string()]
            } else {
                Vec::new()
            };
            let mut lifecycle = CancellationLifecycle::new(workers, 10);
            if previously_registered {
                lifecycle.worker_done("worker")?;
            }
            let expected = if failed {
                lifecycle.work_failed("primary fault");
                CancelOutcome::Failed {
                    reason: "primary fault".into(),
                }
            } else {
                lifecycle.work_completed();
                CancelOutcome::Completed
            };
            assert_eq!(lifecycle.outcome(), Some(&expected));
            assert_eq!(lifecycle.drive(1), DrainStep::Finalized(expected));
        }
    }
    Ok(())
}

#[test]
fn cancellation_lifecycle_emits_sealed_schema_cancel_drain_001_certificates() -> TestResult {
    use fss_core::{CancelDrainOutcomeV1, CancellationDrainCertificateV1};

    // 1. Clean cooperative cancellation with zero abandoned children or outstanding effects.
    let mut clean = CancellationLifecycle::new(["ingest-w1".to_owned(), "flush-w2".to_owned()], 50);
    clean.request(100);
    // Refuses certificate before finalization.
    assert!(
        clean
            .to_cancellation_drain_certificate(
                "region:cam:front",
                "req:cancel:001",
                "virtual_lab_clock",
                vec!["operator_shutdown".to_owned()],
                Vec::new(),
                None,
            )
            .is_err()
    );
    clean.begin_drain(110);
    assert!(matches!(clean.drive(120), DrainStep::Pending(_)));
    clean.worker_done("ingest-w1")?;
    clean.worker_done("flush-w2")?;
    let clean_cert = clean.to_cancellation_drain_certificate(
        "region:cam:front",
        "req:cancel:001",
        "virtual_lab_clock",
        vec!["operator_shutdown".to_owned()],
        Vec::new(),
        None,
    )?;
    assert!(!clean_cert.grants_effect_authority());
    assert_eq!(clean_cert.terminal_outcome, CancelDrainOutcomeV1::Cancelled);
    assert_eq!(
        clean_cert.completed_children,
        vec!["flush-w2".to_owned(), "ingest-w1".to_owned()]
    );
    assert!(clean_cert.abandoned_children.is_empty());
    let final_sample = clean_cert
        .potential_samples
        .last()
        .ok_or("clean drain must emit terminal quiescent potential sample")?;
    assert_eq!(final_sample.value, 0.0);
    assert_eq!(final_sample.regime, "quiescent");
    clean_cert.verify_self_digest()?;
    let wire = clean_cert.to_canonical_bytes()?;
    let json = clean_cert.to_canonical_json()?;
    assert_eq!(
        CancellationDrainCertificateV1::from_canonical_bytes(&wire)?,
        clean_cert
    );
    assert_eq!(
        CancellationDrainCertificateV1::from_json(&json)?,
        clean_cert
    );

    // 2. Timed-out drain preserves stranded workers as abandonedChildren AND immune to late acks.
    let mut stuck = CancellationLifecycle::new(["stuck-a".to_owned(), "ended-b".to_owned()], 10);
    stuck.work_failed("disk_full");
    stuck.begin_drain(200);
    stuck.worker_done("ended-b")?;
    assert!(matches!(
        stuck.drive(210),
        DrainStep::Finalized(CancelOutcome::Indeterminate { .. })
    ));
    // Late ack after finalize MUST NOT remove stuck-a from abandonedChildren!
    stuck.worker_done("stuck-a")?;
    let stuck_cert = stuck.to_cancellation_drain_certificate(
        "region:cam:back",
        "req:cancel:002",
        "virtual_lab_clock",
        vec!["disk_pressure".to_owned()],
        vec!["effect:alert:pending:7".to_owned()],
        None,
    )?;
    assert_eq!(
        stuck_cert.terminal_outcome,
        CancelDrainOutcomeV1::Indeterminate
    );
    assert_eq!(stuck_cert.completed_children, vec!["ended-b".to_owned()]);
    assert_eq!(stuck_cert.abandoned_children, vec!["stuck-a".to_owned()]);
    assert_eq!(
        stuck_cert.outstanding_effects,
        vec!["effect:alert:pending:7".to_owned()]
    );
    assert!(
        stuck_cert
            .reason_chain
            .iter()
            .any(|r| r.contains("disk_full"))
    );
    stuck_cert.verify_self_digest()?;

    // 3. Clean worker drain with an unreconciled outstanding effect MUST settle Indeterminate.
    let mut unreconciled = CancellationLifecycle::new(["w1".to_owned()], 50);
    unreconciled.request(300);
    unreconciled.begin_drain(305);
    unreconciled.worker_done("w1")?;
    let eff_cert = unreconciled.to_cancellation_drain_certificate(
        "region:effect:relay",
        "req:cancel:003",
        "virtual_lab_clock",
        vec!["shutdown".to_owned()],
        vec!["effect:webhook:42".to_owned()],
        None,
    )?;
    assert_eq!(
        eff_cert.terminal_outcome,
        CancelDrainOutcomeV1::Indeterminate
    );
    eff_cert.verify_self_digest()?;

    // 4. Overloaded drain timeout (>1024 bytes of concatenated stranded worker names) + blank
    //    failure reason MUST still emit a valid bounded Indeterminate certificate with every
    //    stranded worker preserved in abandoned_children.
    let many_workers: Vec<String> = (0..60)
        .map(|i| format!("camera-stream-worker-node-{i:03}"))
        .collect();
    let mut overloaded = CancellationLifecycle::new(many_workers, 5);
    overloaded.work_failed("   ");
    overloaded.begin_drain(400);
    assert!(matches!(
        overloaded.drive(405),
        DrainStep::Finalized(CancelOutcome::Indeterminate { .. })
    ));
    let overloaded_cert = overloaded.to_cancellation_drain_certificate(
        "region:site:fleet",
        "req:cancel:004",
        "virtual_lab_clock",
        vec!["fleet_shutdown".to_owned()],
        Vec::new(),
        None,
    )?;
    assert_eq!(
        overloaded_cert.terminal_outcome,
        CancelDrainOutcomeV1::Indeterminate
    );
    assert_eq!(overloaded_cert.abandoned_children.len(), 60);
    assert!(
        overloaded_cert
            .reason_chain
            .iter()
            .all(|r| r.len() <= fss_core::MAX_CANCEL_DRAIN_LONG_BYTES)
    );
    overloaded_cert.verify_self_digest()?;

    Ok(())
}
