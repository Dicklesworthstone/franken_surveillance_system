#!/usr/bin/env bash
# FSS-139 (fss-x4a.14.10): Scalar operator executor for first detector graph e2e.
# Runs the verified YOLOX-Nano scalar oracle conformance, planned-scalar liveness parity,
# model_execution_receipt.v1 emission, malformed/tamper/dtype/nonfinite refusal, stale-generation
# & version refusal, cooperative cancellation & budget pressure, and privacy-mask contracts.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_139_scalar_detector_executor.sh"
e2e_init "fss_139_scalar_detector_executor" "fss-x4a.14.10" "$@"
e2e_cargo_test "fss-reference" "fss_139_scalar_detector_contract"
e2e_summary
