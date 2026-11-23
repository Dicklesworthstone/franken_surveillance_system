#!/usr/bin/env bash
# DOC-039 (fss-x4a.5.39): Integrated mechanical-sympathy and operation-cost doctrine e2e.
# Runs scripts/slo_validate.py against architecture/operation_cost_registry.toml and executes
# the fss-tensor doc_039_mechanical_sympathy_contract suite (live cold/warm benchmark proof over
# FSS-058/119/120 bound to gen:fss1:operation-cost-v2, pre-optimization regression/oracle/
# non-coalescing admission gate, generation-fenced cache separated from canonical truth, narrow
# bounded fair flat combiner with cooperative cancellation, non-coalescing terminal/coverage-loss
# priority channel, and stale/auth/lab/cancel/indeterminate/quarantine fail-closed enforcement).
#
# No-Claim: verifies pure-Rust mechanical-sympathy contracts, cost-row gating, and live hot-path
# latency distributions in fss-tensor; does not certify hardware energy meters or fleet SLOs.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_039_mechanical_sympathy.sh"
e2e_init "doc_039_mechanical_sympathy" "fss-x4a.5.39" "$@"
export FSS_EXPECTED_ROSTER="live_hot_path_benchmark_and_cost_registry_proof,gate_blocks_missing_row_oracle_drift_coalescing_regression,generation_fenced_cache_bounds_and_invalidation,bounded_flat_combiner_fairness_and_cancellation,bounded_channel_non_coalescing_terminal_floor,gate_auth_lab_stale_cancel_indeterminate_quarantine"
e2e_cargo_test "fss-tensor" "doc_039_mechanical_sympathy_contract"
e2e_summary
