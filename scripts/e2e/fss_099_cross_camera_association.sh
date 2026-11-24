#!/usr/bin/env bash
# FSS-099 (fss-x4a.19.1): Geometry- and time-gated cross-camera tracklet association.
# Proves conservative interval/transit gating (TIME-OPERATION-TOLERANCE-001), exact k-best
# competing hypotheses without greedy merging (INV-069), physical contradiction preservation,
# INV-056 calibration gating, MODEL-INV-006 feature-space pinning, anti-biometric/privacy locks
# (INV-037 / RISK-005), FSS-121 pressure shedding, and permutation-invariant checkpoint recovery.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_099_cross_camera_association.sh"
e2e_init "fss_099_cross_camera_association" "fss-x4a.19.1" "$@"
export FSS_EXPECTED_ROSTER="fss_099_geometry_time_gating_k_best_ambiguity_and_contradictions,fss_099_time_tolerance_calibration_feature_privacy_and_pressure,fss_099_checkpoint_recovery_cancel_drain_and_determinism"
e2e_cargo_test "fss-twin" "fss_099_cross_camera_association"
e2e_summary
