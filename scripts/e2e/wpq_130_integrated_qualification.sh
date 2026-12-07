#!/usr/bin/env bash
# WPQ-130 (fss-x4a.19.2): WP-130 integrated cross-camera association qualification & proof bundle.
# Composes real PropertyTwin + multi-camera coverage_map & walkthrough validation (FSS-098) +
# geometry/time-gated CrossCameraAssociator (FSS-099) across k-best ambiguity, contradictions,
# TIME-OPERATION-TOLERANCE-001, INV-056 calibration, MODEL-INV-006 feature spaces, anti-biometric
# privacy locks, FSS-121 pressure shedding, and cancel->drain->checkpoint parity.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/wpq_130_integrated_qualification.sh"
e2e_init "wpq_130_integrated_qualification" "fss-x4a.19.2" "$@"
export FSS_EXPECTED_ROSTER="wpq_130_end_to_end_twin_coverage_and_cross_camera_association,wpq_130_all_safety_critical_fault_families_and_privacy_bounds,wpq_130_cancel_drain_checkpoint_migration_and_replay_parity"
e2e_cargo_test "fss-twin" "wpq_130_integrated_association"
e2e_summary
