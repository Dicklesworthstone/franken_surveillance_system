# Registered Proof Family `TEST-MODEL-HOST-001` (`GATE-050`)

## Scope

`TEST-MODEL-HOST-001` (`fss-x4a.28.10`, registered in `registries/TESTS.md` for `GATE-050`) owns
the executable proof family for **"OOM, hang, crash, malformed output, cleanup, privacy"**.

Implementation lives in:
- [`crates/fss-tensor/src/model_host_proof.rs`](../crates/fss-tensor/src/model_host_proof.rs):
  deterministic 8-case fault-schedule proof runner, content-addressed `ModelHostProofManifest`,
  priced `EvidenceHydrationHandle` metadata, secret/media-free log scanner, and fail-closed
  `Gate050ProofVerifier`;
- [`crates/fss-tensor/tests/test_model_host_001_proof_family.rs`](../crates/fss-tensor/tests/test_model_host_001_proof_family.rs):
  contract, reproducibility, and `GATE-050` adversarial rejection suite pinned against real
  `Cargo.lock` and `registries/TESTS.md` SHA-256 digests;
- [`scripts/e2e/test_model_host_001.sh`](../scripts/e2e/test_model_host_001.sh): direct standalone
  local E2E script (independent of workflow YAML);
- [`scripts/lanes/model.sh`](../scripts/lanes/model.sh): wired into the owning `model` local
  qualification lane composed by `scripts/qualify.sh`.

## Normative Case Matrix

| Case ID | Phase | Contract Proven |
|---|---|---|
| `mh001_nominal_and_deterministic_replay` | `nominal` | Bit-identical tiled vs scalar parity and deterministic rerun manifest/receipt digests |
| `mh001_oom_hard_envelopes_and_zero_leak` | `oom` | `MODEL-INV-008`: pre-exec scratch guard, host OOM fallback & explicit `oom` degrade, accounting ceiling zero-leak |
| `mh001_hang_timeout_bounded_drain` | `hang` | Deadline overrun (`95ms > 1ms`) drains cleanly to CPU fallback or explicit `budget_exhausted` |
| `mh001_crash_restart_and_idempotent_recovery` | `crash` | Host crash fallback / explicit `panicked`, idempotent frame-pool restart replay, `IdempotencyConflict` |
| `mh001_malformed_output_quarantine_and_negative_evidence` | `malformed_output` | NaN, shape mismatch, stale host gen, foreign runtime, lab digest -> fail-closed + quarantine + inactive negative evidence |
| `mh001_cleanup_cancellation_and_quiescence` | `cleanup` | Pre/post-host & mid-pyramid cancel -> zero partial output + `GenerationFramePool::close()` quiescence (`0` slots/leases/bytes) |
| `mh001_privacy_minimization_noninterference_and_log_redaction` | `privacy` | `PRIV-003` redaction before inference, `SEC-004` compartment noninterference, secret/raw-media log leak audit |
| `mh001_stale_generation_atomic_rotation_and_pressure` | `generation_and_pressure` | `FORMAL-007` atomic generation cache purge, thermal pressure downgrade, queue-full shedding |

## `GATE-050` Consumer Contract

`Gate050ProofVerifier::verify` rejects:
- expired manifests (`now_epoch_ms > expires_epoch_ms`);
- missing/partial required cases or duplicate case IDs;
- any non-pass outcome (`fail`, `skipped`, `degraded`, `unknown`, `not_observable`, `indeterminate`);
- orphan work (`zero_orphan_work == false`);
- tampered case or manifest digests;
- laboratory digests anywhere in the manifest or hydration handles;
- toolchain or `registries/TESTS.md` tuple mismatch;
- non-reproducible reruns (`verify_deterministic_reproducibility`);
- any secret, credential, or raw private media marker in emitted JSONL logs.

## Honest Claim Boundary (No-Claim)

This suite proves pure-Rust model-host fault isolation, hard resource envelopes, cleanup/quiescence,
privacy minimization/noninterference, deterministic replay, and `GATE-050` manifest verification
in `fss-tensor`. It does **not** execute physical Apple Metal or NVIDIA CUDA GPU drivers or measure
physical hardware energy rails (`observable_energy_mj` is explicitly `None` when unobservable).
