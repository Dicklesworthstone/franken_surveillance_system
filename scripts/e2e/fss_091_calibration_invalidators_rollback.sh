#!/usr/bin/env bash
# FSS-091 (`fss-x4a.17.4`) E2E verification: calibration invalidators (device,
# firmware, resolution/crop, validity, live reprojection contradiction, mount/
# extrinsics drift, manual withdrawal), cascading extrinsics invalidation,
# atomic reader snapshots, hardware-compatible two-phase rollback, anti-rollback
# floor, and canonical journal crash-replay parity.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_091_calibration_invalidators_rollback.sh"
e2e_init "fss_091_calibration_invalidators_rollback" "fss-x4a.17.4" "$@"
e2e_cargo_test "fss-reference" "calibration_invalidators_rollback_contract"
e2e_summary
