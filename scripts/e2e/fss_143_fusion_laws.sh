#!/usr/bin/env bash
# FSS-143 (fss-x4a.14.14): Model preprocess/postprocess fusion laws and reference tests e2e.
# Runs Laws P1..P5 (0-ULP fused privacy-mask+resize+color+normalize parity, zero privacy leakage,
# identity/letterbox monotonicity, eliminated intermediate buffers) and Laws D1..D5 (YOLOX-Nano
# fused dense-head parity, Rows/Channels layout transposition invariance, NMS idempotence/permutation
# invariance, threshold/privacy monotonicity, fail-closed validation conservation, cancel/budget)
# through the standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_143_fusion_laws.sh"
e2e_init "fss_143_fusion_laws" "fss-x4a.14.14" "$@"
e2e_cargo_test "fss-reference" "fss_143_fusion_laws_contract"
e2e_summary
