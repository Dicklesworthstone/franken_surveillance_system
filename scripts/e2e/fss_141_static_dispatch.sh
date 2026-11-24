#!/usr/bin/env bash
# FSS-141 (fss-x4a.14.12): Static kernel dispatch and canonical decision-path receipts e2e.
# Verifies full YOLOX-Nano static dispatch receipt completeness & order invariance, mixed-class
# optimized/fused/fallback dispatch with 0-ULP scalar parity, and tamper/version/cancel refusals.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_141_static_dispatch.sh"
e2e_init "fss_141_static_dispatch" "fss-x4a.14.12" "$@"
e2e_cargo_test "fss-reference" "fss_141_static_dispatch_contract"
e2e_summary
