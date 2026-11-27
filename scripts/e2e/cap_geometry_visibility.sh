#!/usr/bin/env bash
# CAP- GEO visibility (fss-2h5zq.54).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_geometry_visibility.sh"
e2e_init "geometry_visibility" "fss-2h5zq.54" "$@"

_CAP_GEOMETRY_VISIBILITY_ROSTER=(
    scene_open_yard_all_visible
    scene_wall_half_occluded_and_multi_camera_coverage
    scene_camera_facing_away_outside_frustum_and_frustum_only_honesty
    metamorphic_rigid_world_transform_invariance
    metamorphic_moving_occluder_and_privacy_mask_precedence
    budget_exhaustion_and_cooperative_cancellation
    canonical_digest_and_basis_stability
    differential_against_fss_geometry_handoff_prediction
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_GEOMETRY_VISIBILITY_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "geometry_coverage_contract"
e2e_summary
