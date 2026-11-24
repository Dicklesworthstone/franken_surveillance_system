#!/usr/bin/env bash
# FSS-069 (fss-x4a.13.9): Remote archive restore and fault matrix sealed proof e2e.
# Exercises all 14 deterministic restore/fault/cancel/lag/corrupt/encryption/pressure scenarios
# across InMemory oracle and RemoteProviderSimulator, cross-run bit-identical replay, and
# standalone proof-tamper/exclusion-suppression rejection.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_069_restore_fault_matrix.sh"
e2e_init "fss_069_restore_fault_matrix" "fss-x4a.13.9" "$@"

export FSS_EXPECTED_ROSTER="fss069_full_14_scenario_matrix_passes_and_verifies_standalone,fss069_cross_run_bit_identical_replay_and_multi_seed_stability,fss069_standalone_verifier_rejects_tampered_proof_hidden_exclusions_and_elevated_claims"
e2e_cargo_test "fss-object" "restore_fault_matrix_contract"
e2e_summary
