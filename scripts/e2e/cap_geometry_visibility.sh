#!/usr/bin/env bash
# CAP- GEO visibility (fss-2h5zq.54).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_geometry_visibility.sh"
e2e_init "geometry_visibility" "fss-2h5zq.54" "$@"
e2e_cargo_test "fss-reference" "geometry_coverage_contract"
e2e_summary
