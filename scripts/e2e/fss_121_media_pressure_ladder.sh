#!/usr/bin/env bash
# FSS-121 (fss-x4a.12.20): Registered media pressure degradation ladder e2e.
# Runs the fss-core fss_121_media_pressure_ladder suite (ordered 6-rung registered ladder across
# H.264/H.265/MJPEG contracts, INV-040 five non-droppable protected custody classes, policy floor
# enforcement, hysteresis/dwell recovery, 128-seed metamorphic monotonicity/permutation/DEP-INV-009
# absent-accelerator campaign, malformed/duplicate/conflict/reorder/clock-regression/stale-gen/
# stale-telemetry/budget/cancel/crash-restart/indeterminate/quarantine faults) through the standard
# structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_121_media_pressure_ladder.sh"
e2e_init "fss_121_media_pressure_ladder" "fss-x4a.12.20" "$@"
export FSS_EXPECTED_ROSTER="fss_121_ordered_six_rung_ladder_and_work_admission_matrix,fss_121_hysteresis_dwell_and_metamorphic_monotonicity,fss_121_faults_malformed_duplicate_reorder_clock_stale_cancel_crash_restart"
e2e_cargo_test "fss-core" "fss_121_media_pressure_ladder"
e2e_summary
