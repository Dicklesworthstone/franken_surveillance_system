#!/usr/bin/env bash
# TEST-SCHEDULE-001 (`fss-x4a.28.3`, mandatory before GATE-020):
# Deterministic cancellation and fault schedule exploration proof family.
#
# Exercises:
#   1. Full 10-case `fss-runtime` `lab_schedule_exploration` suite over `asupersync::lab::LabRuntime`
#      (multi-seed replay, 4-worker convergence, virtual time + deadlines, 16-seed cancel races,
#      16-seed effect/lease races, hierarchical region cancel + non-cooperative Indeterminate,
#      all 5 FSS-030 crash cut points + cold journal recovery, concurrent budget pressure + atomic
#      overdraft, adversarial stale-snapshot/duplicate/FORMAL-008 refusals, sealed LabSession drain).
#   2. Unit & adversarial fail-closed tests for the content-addressed GATE-020 proof manifest verifier.
#   3. Content-addressed proof manifest emission + independent fail-closed verification over the
#      snapshotted case log (proving all 10 required cases passed, zero leaks, pinned
#      toolchain/Cargo.lock/TESTS.md, and secret-free logs), retained alongside the run log.
#   4. 128-seed RTSP/TUTK/daemon/alert deterministic fault campaign (`asupersync_lab_fault_campaign`),
#      cancellation completion/drain contracts (`cancellation_completion_contract`), blocking-pool
#      drain (`drained_blocking_contract`), and nested-region FORMAL-001/FORMAL-008 schedule proof
#      manifest verification (`test_schedule_001_proof_family`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/test_schedule_001.sh"
e2e_init "test_schedule_001" "fss-x4a.28.3" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

FSS_EXPECTED_ROSTER="ts001_multi_seed_deterministic_replay,ts001_multi_worker_canonical_convergence,ts001_virtual_time_advancement_and_deadlines,ts001_cancellation_interleavings_drain_all_obligations,ts001_effect_commit_cancel_and_lease_revocation_races,ts001_hierarchical_region_cancel_and_non_cooperative_indeterminate,ts001_crash_cut_points_and_cold_journal_recovery,ts001_concurrent_budget_pressure_and_atomic_overdraft_refusal,ts001_adversarial_stale_snapshot_duplicate_and_formal_008_cancel_staging,ts001_owned_async_task_effect_cancel_and_obligation_isolation" \
  e2e_cargo_test "fss-runtime" "lab_schedule_exploration"

e2e_step "test_schedule_001_proof_verifier_unit_tests" -- \
  python3 -m unittest -v tests/test_schedule_001_proof_verifier.py
e2e_expect_exit "test_schedule_001_proof_verifier_unit_tests" 0

if [[ -z "${_E2E_ONLY:-}" && "${_E2E_LIST:-0}" -eq 0 ]]; then
  CAPTURED_LOG="${_E2E_RUN_DIR}/test_schedule_001_cases.jsonl"
  MANIFEST_PATH="${_E2E_RUN_DIR}/test_schedule_001_manifest.v1.json"
  cp "${_E2E_LOG_FILE}" "${CAPTURED_LOG}"

  e2e_step "test_schedule_001_build_proof_manifest" -- \
    python3 "${ROOT}/scripts/test_schedule_001_proof.py" build \
      --log "${CAPTURED_LOG}" \
      --output "${MANIFEST_PATH}"
  e2e_expect_exit "test_schedule_001_build_proof_manifest" 0

  e2e_step "test_schedule_001_verify_proof_manifest" -- \
    python3 "${ROOT}/scripts/test_schedule_001_proof.py" verify \
      --manifest "${MANIFEST_PATH}" \
      --log "${CAPTURED_LOG}"
  e2e_expect_exit "test_schedule_001_verify_proof_manifest" 0
fi

e2e_step "asupersync_lab_fault_campaign" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-runtime --test asupersync_lab_fault_campaign -- --nocapture
e2e_expect_exit "asupersync_lab_fault_campaign" 0

e2e_step "cancellation_completion_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-runtime --test cancellation_completion_contract -- --nocapture
e2e_expect_exit "cancellation_completion_contract" 0

e2e_step "drained_blocking_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-runtime --test drained_blocking_contract -- --nocapture
e2e_expect_exit "drained_blocking_contract" 0

e2e_step "test_schedule_001_proof_family" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-runtime --test test_schedule_001_proof_family -- --nocapture
e2e_expect_exit "test_schedule_001_proof_family" 0

e2e_summary
