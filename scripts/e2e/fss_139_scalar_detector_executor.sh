#!/usr/bin/env bash
# FSS-139 (`fss-x4a.14.10`) E2E verification: scalar operator executor for first detector graph.
# Runs both fss-reference contract suites through the standard structured JSON-lines E2E harness:
#   - `fss_139_scalar_detector_contract`: YOLOX-Nano scalar oracle conformance, planned-scalar
#     liveness parity, model_execution_receipt.v1 emission, malformed/tamper/dtype/nonfinite
#     refusal, stale-generation & version refusal, cooperative cancellation & budget pressure,
#     and privacy-mask contracts (6 pinned CAPLOG steps).
#   - `fss_139_scalar_detector_executor_contract`: real 12-node ONNX detector fixture
#     (`detector_split_pool.onnx`), raw RGB frame preprocessing, ModelInvocationReceipt binding,
#     4-way 0-ULP equivalence (ScalarExecutor == PlannedScalar == OptimizedGraph 1T/2T ==
#     independent mathematical oracle), Model IR v2 detector neck/head, and fail-closed
#     fault/budget/cancel/generation/dtype/non-finite abstention campaigns.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_139_scalar_detector_executor.sh"

e2e_init "fss_139_scalar_detector_executor" "fss-x4a.14.10" "$@"

FSS_EXPECTED_ROSTER="fss139_yolox_nano_scalar_oracle_and_cold_reload,fss139_subgraph_planned_parity_and_receipt,fss139_malformed_tamper_dtype_shape_nonfinite,fss139_stale_generation_and_version_refusal,fss139_cancellation_and_budget_pressure,fss139_privacy_mask_and_source_binding" \
  e2e_cargo_test "fss-reference" "fss_139_scalar_detector_contract"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "fss_139_scalar_detector_executor_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-reference --test fss_139_scalar_detector_executor_contract -- --nocapture
e2e_expect_exit "fss_139_scalar_detector_executor_contract" 0

e2e_summary
