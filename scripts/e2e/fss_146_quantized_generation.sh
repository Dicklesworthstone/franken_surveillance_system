#!/usr/bin/env bash
# FSS-146 (fss-x4a.14.17): Quantized model generation and calibration receipts e2e.
# Verifies all 4 pure-Rust quantization schemes (sym int8 per-tensor/per-channel, asym uint8,
# group-wise int4 nibble-packed), quantized MatMul differential parity vs ScalarExecutor,
# MODEL-INV-006 anti-mixed-score-space separation, held-out calibration receipts, anti-leakage,
# anti-throughput-only quality gates, and fail-closed tamper refusals.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_146_quantized_generation.sh"
e2e_init "fss_146_quantized_generation" "fss-x4a.14.17" "$@"
e2e_cargo_test "fss-model-ir" "model_quantization_contract"
e2e_summary
