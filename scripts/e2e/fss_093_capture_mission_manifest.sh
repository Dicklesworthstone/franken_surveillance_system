#!/usr/bin/env bash
# FSS-093 (fss-x4a.18.1): Drone/manual capture mission manifest canonical binary codec,
# unknown-version refusal, scale-anchor (INV-019), privacy-exclusion (INV-054), and tombstone E2E.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_093_capture_mission_manifest.sh"
e2e_init "fss_093_capture_mission_manifest" "fss-x4a.18.1" "$@"

e2e_cargo_test "fss-twin" "fss_093_capture_mission_manifest"
e2e_summary
