#!/usr/bin/env bash
# CAP- INGEST MJPEG frame splitter (fss-2h5zq.22).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_ingest_mjpeg.sh"
e2e_init "ingest_mjpeg" "fss-2h5zq.22" "$@"

_CAP_INGEST_MJPEG_ROSTER=(
    cancellation_checkpoints
    marker_search_across_blocks
    edge_case_appn_com_ffd9_shielding
    edge_case_byte_stuffing
    edge_case_restart_markers
    edge_case_zero_length_segment
    edge_case_fill_bytes_runs
    edge_case_zero_components
    synthetic_stream_variants
    fixture_gray_16x16_flat.jpg
    fixture_gray_16x16_gradient.jpg
    fixture_gray_33x17_checkerboard.jpg
    fixture_brown_luma_q100.jpg
    fixture_brown_luma_qfix.jpg
    fixture_rgb_16x16_flat_444.jpg
    fixture_rgb_16x16_gradient_420.jpg
    fixture_rgb_33x17_checkerboard_420.jpg
    fixture_rgb_64x48_colorbars_420.jpg
    fixture_rgb_64x48_colorbars_444.jpg
    fixture_rgb_64x48_colorbars_422.jpg
    fixture_rgb_64x48_restart_ri5.jpg
    fixture_rgb_64x48_app_com_ffd9.jpg
    fixture_mjpeg_clean_3frames.mjpeg
    fixture_mjpeg_truncated_last.mjpeg
    fixture_mjpeg_garbage_between_frames.mjpeg
    fixture_mjpeg_zero_length.mjpeg
    fixture_mjpeg_dimension_change.mjpeg
    delegated_jpeg_fixtures
    gauntlet_omissions_and_garbage
    gauntlet_in_frame_anomalies
    limits_enforcement_boundaries
    gauntlet_middle_frame_resync
    gauntlet_flood_limits
    mutation_gauntlet_10k
    gauntlet_cut_headers
    gauntlet_nested_soi
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_INGEST_MJPEG_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "mjpeg_split_contract"
e2e_summary
