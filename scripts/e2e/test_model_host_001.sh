#!/usr/bin/env bash
# TEST-MODEL-HOST-001 (`fss-x4a.28.10`, mandatory before GATE-050):
# Registered proof family: OOM, hang, crash, malformed output, cleanup, privacy, quotas,
# and foreign-runtime absence (`FSS-149`).
#
# Direct standalone local invocation (also wired into scripts/lanes/model.sh -> scripts/qualify.sh).
# Runs:
#   - `fss-tensor` `test_model_host_001_proof_family` (10 pinned CAPLOG steps):
#     1. Nominal execution and bit-identical deterministic replay from pinned seed + schedule;
#     2. OOM hard envelopes (pre-execution scratch guard, host OOM fallback/degrade, accounting ceiling);
#     3. Hang / wall-time deadline timeout bounded drain without orphan work;
#     4. Host crash recovery + idempotent frame-pool restart replay + IdempotencyConflict detection;
#     5. Malformed output quarantine (NaN, shape mismatch, stale host gen, foreign runtime, lab digest)
#        with immutable inactive negative-evidence retention;
#     6. Cooperative cancellation cleanup (pre-dispatch, post-host drain, mid-pyramid) and pool quiescence;
#     7. Privacy minimization before inference (PRIV-003), cross-compartment noninterference (SEC-004),
#        and secret/raw-media-free structured log audit;
#     8. Atomic generation rotation (FORMAL-007), thermal pressure downgrade, and queue-full shedding;
#     9. Fail-closed GATE-050 manifest verifier rejecting missing, expired, partial, skipped, degraded,
#        tampered, lab-digested, tuple-mismatched, non-reproducible, and secret-leaking proofs.
#   - `fss-reference` `test_model_host_001_proof_family`: OOM/memory-pressure refusal, deadline/cancel
#     drain, crash/panic isolation, malformed-output/latest-alias refusal, zero-leak cleanup, PRIV-003.
#   - `fss-model-ir` `quotas_family` and `scripts/foreign_model_runtime_absence.py`.
#
# No-Claim: verifies pure-Rust contracts, simulated isolated Apple/NVIDIA host faults, and
# GATE-050 manifest consumption; does not execute physical Metal/CUDA GPU drivers or measure
# physical hardware energy rails.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/test_model_host_001.sh"

e2e_init "test_model_host_001" "fss-x4a.28.10" "$@"

FSS_EXPECTED_ROSTER="mh001_nominal_and_deterministic_replay,mh001_oom_hard_envelopes_and_zero_leak,mh001_hang_timeout_bounded_drain,mh001_crash_restart_and_idempotent_recovery,mh001_malformed_output_quarantine_and_negative_evidence,mh001_cleanup_cancellation_and_quiescence,mh001_privacy_minimization_noninterference_and_log_redaction,mh001_stale_generation_atomic_rotation_and_pressure,gate050_manifest_verified_and_reproducible,gate050_rejects_invalid_proofs" \
  e2e_cargo_test "fss-tensor" "test_model_host_001_proof_family"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "test_model_host_001_reference_proof_family" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-reference --test test_model_host_001_proof_family -- --nocapture
e2e_expect_exit "test_model_host_001_reference_proof_family" 0

e2e_step "test_model_host_001_quotas_family" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-model-ir --test quotas_family
e2e_expect_exit "test_model_host_001_quotas_family" 0

e2e_step "test_model_host_001_foreign_runtime_absence" -- \
  python3 "${ROOT}/scripts/foreign_model_runtime_absence.py"
e2e_expect_exit "test_model_host_001_foreign_runtime_absence" 0

e2e_summary
