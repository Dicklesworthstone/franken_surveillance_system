#![forbid(unsafe_code)]
//! Contract & fault proof suite for `MODEL-ACCEL-001` (`fss-x4a.14.23.5`):
//! "Accelerators have no credentials, canonical-ledger mutation, or effect authority
//! and cannot be a correctness dependency."

use std::time::Instant;

use fss_core::{ContentDigest, Generation};
use fss_model_ir::accelerator::{
    AccelError, AcceleratorAttemptOutcome, AcceleratorBackend, AcceleratorFailureKind,
    AcceleratorIsolationEnvelope, AcceleratorIsolator, AcceleratorRoute, BoundedTensorJobSpec,
    UnavailableAcceleratorBackend,
};
use fss_model_ir::differential::NumericTolerance;
use fss_tensor::DType;

fn emit_caplog(step: &str, duration_ms: u128, summary_json: &str) {
    println!(
        "CAPLOG {{\"step\":\"{step}\",\"verdict\":\"pass\",\"exit\":0,\"duration_ms\":{duration_ms},\"expected\":{summary_json},\"observed\":{summary_json}}}"
    );
}

fn base_spec(job_id: &str) -> BoundedTensorJobSpec {
    BoundedTensorJobSpec {
        job_id: job_id.to_owned(),
        model_root: ContentDigest::sha256(b"model:yolox:v1"),
        model_generation: Generation(1),
        ir_digest: ContentDigest::sha256(b"ir:yolox:v1"),
        input_digest: ContentDigest::sha256(b"frame:0001"),
        input_shape: vec![1, 3, 64, 64],
        input_dtype: DType::F32,
        input_bytes: 1 * 3 * 64 * 64 * 4,
        max_input_bytes: 1024 * 1024,
        max_output_bytes: 4096,
        max_scratch_bytes: 4 * 1024 * 1024,
        deadline_ns: 10_000_000,
        tolerance: NumericTolerance::operator_default(),
        expected_device_generation: "accel:npu-sim.v1".to_owned(),
        isolation: AcceleratorIsolationEnvelope::strict(),
    }
}

struct ScriptedAccel {
    calls: usize,
    outcome: AcceleratorAttemptOutcome,
}

impl AcceleratorBackend for ScriptedAccel {
    fn execute_job(&mut self, _spec: &BoundedTensorJobSpec) -> AcceleratorAttemptOutcome {
        self.calls += 1;
        self.outcome.clone()
    }
}

#[test]
fn model_accel_001_zero_authority_and_bounded_job_validation() {
    let start = Instant::now();
    let mut backend = ScriptedAccel {
        calls: 0,
        outcome: AcceleratorAttemptOutcome::Failed(AcceleratorFailureKind::Unavailable),
    };
    let mut iso = AcceleratorIsolator::new();

    // Every single authority-smuggling flag MUST fail closed BEFORE invoking backend!
    let forbidden_envelopes = [
        AcceleratorIsolationEnvelope {
            has_credentials: true,
            ..AcceleratorIsolationEnvelope::strict()
        },
        AcceleratorIsolationEnvelope {
            can_mutate_canonical_ledger: true,
            ..AcceleratorIsolationEnvelope::strict()
        },
        AcceleratorIsolationEnvelope {
            grants_effect_authority: true,
            ..AcceleratorIsolationEnvelope::strict()
        },
        AcceleratorIsolationEnvelope {
            has_network_access: true,
            ..AcceleratorIsolationEnvelope::strict()
        },
        AcceleratorIsolationEnvelope {
            cpu_correctness_independent: false,
            ..AcceleratorIsolationEnvelope::strict()
        },
    ];
    for (i, env) in forbidden_envelopes.iter().enumerate() {
        let mut spec = base_spec(&format!("job:forbidden-{i}"));
        spec.isolation = *env;
        let err = iso
            .execute_bounded_job(&spec, &mut backend, false, true, |_| {
                Ok((vec![1.0], vec![1]))
            })
            .unwrap_err();
        assert!(matches!(err, AccelError::ForbiddenAuthorityBoundary(_)));
    }
    assert_eq!(
        backend.calls, 0,
        "forbidden authority jobs must NEVER reach backend"
    );

    // Input budget overflow fails closed before dispatch.
    let mut over = base_spec("job:over-input");
    over.input_bytes = over.max_input_bytes + 1;
    assert!(matches!(
        iso.execute_bounded_job(&over, &mut backend, false, true, |_| Ok((
            vec![1.0],
            vec![1]
        ))),
        Err(AccelError::InputBudgetExceeded { .. })
    ));
    assert_eq!(backend.calls, 0);

    // Cooperative cancellation drains cleanly with zero partial outputs and zero backend calls.
    let cancel_res = iso
        .execute_bounded_job(&base_spec("job:cancel"), &mut backend, true, true, |_| {
            panic!("CPU oracle must not execute on cancelled job")
        })
        .unwrap();
    assert_eq!(cancel_res.receipt.route, AcceleratorRoute::Cancelled);
    assert!(cancel_res.values.is_empty());
    assert!(cancel_res.receipt.output_digest.is_none());
    cancel_res.receipt.verify().unwrap();
    assert_eq!(backend.calls, 0);

    emit_caplog(
        "model_accel_001_zero_authority_validation",
        start.elapsed().as_millis(),
        "{\"contract\":\"MODEL-ACCEL-001\",\"authority_refusals\":5,\"budget_refusal\":true,\"cancel_clean\":true,\"backend_calls\":0}",
    );
}

#[test]
fn model_accel_001_cpu_correctness_independence_and_divergence_quarantine() {
    let start = Instant::now();
    let cpu_vals = vec![0.25_f32, -0.5, 1.0, 0.125];
    let cpu_shape = vec![1, 4];

    // 1. No accelerator present -> seamless deterministic CPU fallback with honest receipt.
    let mut iso = AcceleratorIsolator::new();
    let mut unavail = UnavailableAcceleratorBackend;
    let res_unavail = iso
        .execute_bounded_job(
            &base_spec("job:cpu-only"),
            &mut unavail,
            false,
            true,
            |_| Ok((cpu_vals.clone(), cpu_shape.clone())),
        )
        .unwrap();
    assert_eq!(
        res_unavail.receipt.route,
        AcceleratorRoute::CpuReferenceFallback {
            reason: AcceleratorFailureKind::Unavailable
        }
    );
    assert_eq!(res_unavail.values, cpu_vals);
    assert!(!iso.is_quarantined());
    res_unavail.receipt.verify().unwrap();

    // 2. Healthy accelerator matching CPU envelope within tolerance -> AcceleratorAdmitted.
    let mut good_accel = ScriptedAccel {
        calls: 0,
        outcome: AcceleratorAttemptOutcome::Completed {
            output_shape: cpu_shape.clone(),
            output_values: vec![0.250_000_1, -0.5, 1.0, 0.125],
            device_generation: "accel:npu-sim.v1".to_owned(),
            elapsed_ns: 2_000_000,
        },
    };
    let res_ok = iso
        .execute_bounded_job(
            &base_spec("job:admitted"),
            &mut good_accel,
            false,
            true,
            |_| Ok((cpu_vals.clone(), cpu_shape.clone())),
        )
        .unwrap();
    assert_eq!(res_ok.receipt.route, AcceleratorRoute::AcceleratorAdmitted);
    assert!(!res_ok.receipt.grants_effect_authority);
    assert!(!res_ok.receipt.can_mutate_canonical_ledger);
    res_ok.receipt.verify().unwrap();

    // 3. Transient device reset & thermal throttle fall back cleanly to CPU reference.
    for kind in [
        AcceleratorFailureKind::DeviceReset,
        AcceleratorFailureKind::ThermalThrottled,
        AcceleratorFailureKind::Timeout,
        AcceleratorFailureKind::MemoryExhausted,
    ] {
        let mut fault_accel = ScriptedAccel {
            calls: 0,
            outcome: AcceleratorAttemptOutcome::Failed(kind),
        };
        let res = iso
            .execute_bounded_job(
                &base_spec(&format!("job:fault-{}", kind.stable_id())),
                &mut fault_accel,
                false,
                true,
                |_| Ok((cpu_vals.clone(), cpu_shape.clone())),
            )
            .unwrap();
        assert_eq!(
            res.receipt.route,
            AcceleratorRoute::CpuReferenceFallback { reason: kind }
        );
        assert_eq!(res.values, cpu_vals);
        res.receipt.verify().unwrap();
    }

    // 4. Numeric divergence quarantines the accelerator, refuses the bad output, and serves CPU!
    let mut bad_accel = ScriptedAccel {
        calls: 0,
        outcome: AcceleratorAttemptOutcome::Completed {
            output_shape: cpu_shape.clone(),
            output_values: vec![0.25, -0.5, 9.99, 0.125], // massive drift!
            device_generation: "accel:npu-sim.v1".to_owned(),
            elapsed_ns: 1_000_000,
        },
    };
    let res_div = iso
        .execute_bounded_job(
            &base_spec("job:diverged"),
            &mut bad_accel,
            false,
            true,
            |_| Ok((cpu_vals.clone(), cpu_shape.clone())),
        )
        .unwrap();
    assert_eq!(
        res_div.receipt.route,
        AcceleratorRoute::CpuReferenceFallback {
            reason: AcceleratorFailureKind::NumericDivergence
        }
    );
    assert_eq!(res_div.values, cpu_vals);
    assert!(iso.is_quarantined());
    assert_eq!(
        iso.quarantine_reason(),
        Some(AcceleratorFailureKind::NumericDivergence)
    );
    assert!(res_div.receipt.accelerator_quarantined);
    res_div.receipt.verify().unwrap();

    // 5. Once quarantined, subsequent jobs bypass the bad accelerator without calling it again!
    let calls_before = bad_accel.calls;
    let res_post = iso
        .execute_bounded_job(
            &base_spec("job:post-quarantine"),
            &mut bad_accel,
            false,
            true,
            |_| Ok((cpu_vals.clone(), cpu_shape.clone())),
        )
        .unwrap();
    assert_eq!(bad_accel.calls, calls_before);
    assert_eq!(res_post.values, cpu_vals);
    assert!(res_post.receipt.accelerator_quarantined);

    // 6. Receipt tamper detection fails closed.
    let mut tampered = res_div.receipt;
    tampered.grants_effect_authority = true;
    assert!(matches!(
        tampered.verify(),
        Err(AccelError::ForbiddenAuthorityBoundary(_))
    ));

    emit_caplog(
        "model_accel_001_fallback_and_quarantine",
        start.elapsed().as_millis(),
        &format!(
            "{{\"contract\":\"MODEL-ACCEL-001\",\"cpu_fallback_verified\":true,\"divergence_quarantined\":true,\"post_quarantine_bypass\":true,\"receipt_digest\":\"{}\"}}",
            res_post.receipt.receipt_digest
        ),
    );
}
