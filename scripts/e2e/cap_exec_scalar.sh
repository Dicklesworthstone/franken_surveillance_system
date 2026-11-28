#!/usr/bin/env bash
# CAP- scalar executor (fss-2h5zq.46).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_exec_scalar.sh"
e2e_init "exec_scalar" "fss-2h5zq.46" "$@"

_CAP_EXEC_SCALAR_ROSTER=(
    conv2d_relu_add_3op
    conv2d_asymmetric_padding
    conv2d_grouped_bias
    conv2d_metamorphic_delta
    relu_idempotent
    sigmoid_golden
    broadcast_add_sub
    maxpool2d_ceil_mode_true_false
    maxpool2d_ceil_mode_equality_boundary
    matmul_golden
    reshape_round3_contract
    softmax_metamorphic_invariance
    exp_vector_pinned_bits
    formerly_unsupported_opcodes_execute
    dtype_refusal_before_execution
    version_helper_contract
    weight_input_binding_missing_port
    shape_mismatch_refusal
    budget_exceeded_refusal
    cancellation_cooperative
    preprocess_program
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_EXEC_SCALAR_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "scalar_executor_contract"
e2e_summary
