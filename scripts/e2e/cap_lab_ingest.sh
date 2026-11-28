#!/usr/bin/env bash
# CAP- INGEST command (fss-2h5zq.18): the LAB ingest command was superseded by the product
# command `fss-file import` (fss-2h5zq.17); this script runs the `fss-file import` contract
# tests (crates/fss-cli/tests/lab_ingest_cli.rs) through the standard e2e harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_lab_ingest.sh"
e2e_init "lab_ingest" "fss-2h5zq.18" "$@"

_CAP_LAB_INGEST_ROSTER=(
    clean_h264_import
    clean_mjpeg_import
    clean_jpeg_import
    clean_determinism_across_roots
    repeated_import_idempotent
    truncated_last_degraded
    garbage_between_frames_omissions
    zero_length_refused
    oversize_refused_before_allocation
    out_of_range_chunk_zero
    multi_chunk_same_spans_new_identity
    rtpplay_import_and_auto_refused
    reopen_verify_rederives_source
    foreign_site_lineage_refused
    rtsp_clean_transcript_import
    rtsp_auth_required_refused
    rtsp_interleave_split_import
    rtsp_session_timeout_header
    rtsp_rtcp_rsize
    rtsp_sr_absent
    rtsp_get_parameter_keepalive
    rtsp_bad_content_length_refused
    rtsp_decodable_continuity_verified_and_loss_degraded
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_LAB_INGEST_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-cli" "lab_ingest_cli"
e2e_summary
