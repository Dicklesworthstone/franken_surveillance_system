#!/usr/bin/env bash
# CAP- DECODE lab command (fss-2h5zq.44): `fss-lab decode` per fixture against the goldens,
# determinism across two roots, the truncated-last degraded case and receipted refusals.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_decode.sh"
e2e_init "lab_decode" "fss-2h5zq.44" "$@"

_CAP_LAB_DECODE_ROSTER=(
    clean_determinism_across_roots
    clean_frame_0
    clean_frame_1
    clean_frame_2
    truncated_last
    gray_refusals
    single_jpeg_text
    non_empty_root
    missing_interpretation
    garbage_between_frames
    dimension_change
    zero_length
    full_hd_decode
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_LAB_DECODE_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-cli" "lab_decode_cli"
e2e_summary
