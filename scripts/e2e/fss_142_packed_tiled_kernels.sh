#!/usr/bin/env bash
# FSS-142 (fss-x4a.14.13): Packed-weight and tiled CPU matrix kernels in safe Rust e2e.
# Verifies dense/pointwise/depthwise/grouped/dilated/fused packed Conv2d, 4x8 tiled batched
# broadcast MatMul, structured scoped multi-threading bit-identity, and fail-closed fault handling.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_142_packed_tiled_kernels.sh"
e2e_init "fss_142_packed_tiled_kernels" "fss-x4a.14.13" "$@"
e2e_cargo_test "fss-reference" "fss_142_packed_tiled_kernels_contract"
e2e_summary
