#!/usr/bin/env bash
# CAP- GEO visibility (fss-2h5zq.54): runs both geometry_coverage_contract (8 pinned CAPLOG
# steps) and ground_visibility_coverage_contract (10 pinned CAPLOG steps) through the shared
# E2E harness with per-target scoped FSS_EXPECTED_ROSTER enforcement.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_geometry_visibility.sh"
e2e_init "geometry_visibility" "fss-2h5zq.54" "$@"

# Match `--list` and `--only` against both target names and individual CAPLOG observations,
# executing the complete owning target with its exact pinned roster.
run_native_cases() {
    local target="$1" roster="$2" step
    local -a observations
    IFS=, read -r -a observations <<< "$roster"
    if [[ "$_E2E_LIST" == 1 ]]; then
        printf '%s\n' "$target" "${observations[@]}"
        return 0
    fi
    for step in "$target" "${observations[@]}"; do
        if _e2e_step_matches_only "$step"; then
            FSS_EXPECTED_ROSTER="$roster" _E2E_ONLY="$target" e2e_cargo_test "fss-reference" "$target"
            return
        fi
    done
}

_CAP_GEOMETRY_COVERAGE_ROSTER=(
    scene_open_yard_all_visible
    scene_wall_half_occluded_and_multi_camera_coverage
    scene_camera_facing_away_outside_frustum_and_frustum_only_honesty
    metamorphic_rigid_world_transform_invariance
    metamorphic_moving_occluder_and_privacy_mask_precedence
    budget_exhaustion_and_cooperative_cancellation
    canonical_digest_and_basis_stability
    differential_against_fss_geometry_handoff_prediction
)

_CAP_GROUND_VISIBILITY_ROSTER=(
    open_yard
    half_wall
    translated_wall
    moved_wall
    facing_away
    wall_ray_budget
    "retained_open_sensor:vis-mesh-east"
    "retained_open_sensor:vis-mesh-west"
    "retained_occluded_sensor:vis-mesh-east"
    "retained_occluded_sensor:vis-mesh-west"
)

run_native_cases "geometry_coverage_contract" "$(IFS=,; printf '%s' "${_CAP_GEOMETRY_COVERAGE_ROSTER[*]}")"
run_native_cases "ground_visibility_coverage_contract" "$(IFS=,; printf '%s' "${_CAP_GROUND_VISIBILITY_ROSTER[*]}")"
e2e_summary
