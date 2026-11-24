#!/usr/bin/env bash
# FSS-094 (fss-x4a.22.1): Recorded DJI media + SRT telemetry importer E2E suite
# (fixed-point telemetry parsing, GPS privacy redaction, FrameCnt gap witnesses, manifest binding).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_094_dji_recorded_importer.sh"
e2e_init "fss_094_dji_recorded_importer" "fss-x4a.22.1" "$@"

e2e_cargo_test "fss-twin" "fss_094_dji_recorded_importer"
e2e_summary
