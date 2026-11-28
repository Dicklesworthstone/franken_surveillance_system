#!/usr/bin/env bash
# CAP- INGEST Annex B splitter (fss-2h5zq.20).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_ingest_annexb.sh"
e2e_init "ingest_annexb" "fss-2h5zq.20" "$@"

_CAP_INGEST_ANNEXB_ROSTER=(
    manifest_clean_h264
    synthetic_standard
    synthetic_multi_slice
    padding_and_leading_zeros
    no_aud_grouping
    empty_and_no_start_code
    zero_length_and_truncated
    forbidden_zero_bit
    leading_garbage_limits
    emulation_prevention
    slice_header_syntax
    undecodable_flag
    unsupported_extensions
    limits_boundaries
    cooperative_cancellation
    mutant_kill_table
    mutation_gauntlet_10k
    loop_and_mid_push_limits
    validation_ceiling_bypass
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_INGEST_ANNEXB_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "annexb_split_contract"
e2e_summary
