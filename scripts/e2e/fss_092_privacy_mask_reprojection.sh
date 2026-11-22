#!/usr/bin/env bash
# FSS-092 (`fss-x4a.17.5`) E2E verification: uncertainty-aware privacy-mask
# reprojection with conservative safety margins, fail-closed calibration gating,
# 2D calibration/crop migration, two-phase commit/reconcile, and crash replay.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_092_privacy_mask_reprojection.sh"
e2e_init "fss_092_privacy_mask_reprojection" "fss-x4a.17.5" "$@"

e2e_cargo_test "fss-reference" "privacy_mask_reprojection_contract"

e2e_summary
