#!/usr/bin/env bash
# CAP- CAPSTONE pipeline (tests) (`fss-2h5zq.62`):
# Flagship end-to-end proof of the real-bytes capability bridge across `fss-file`, `fss-event`,
# `fss-lab`, and `fss` (`doctor`, `status`, `session open/orient/handoff`).
#
# Exercises:
#   1. All 4 committed media fixture classes (MJPEG, JPEG, H.264 Annex-B, RFC 6184 RTP rtpplay):
#      import -> verify -> decode -> independent library digest-chain re-verification ->
#      scalar activity executor (`file-activity`) -> read-only `fss doctor` & `fss status`.
#   2. Full two-sensor real-bytes capstone (`fss-2h5zq.61`): two MJPEG imports ->
#      `fss-event corroborate` (preview + approval) -> `fss-event alert` (propose -> prepare ->
#      loopback HTTP POST -> `adapter_accepted`) -> `fss session open/orient/handoff` ->
#      `fss doctor`/`fss status` cross-check -> idempotent rerun with zero duplicate effects.
#   3. Fault injections: lost-ack indeterminate alert (never resends, `fss doctor` exit 3),
#      complete 29-row `fss-lab crash-matrix`, and torn-ledger-tail detection + `fss-lab recover`.
#   4. Bit-identical determinism across independent fresh deployment roots.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_pipeline.sh"
e2e_init "cap_pipeline" "fss-2h5zq.62" "$@"

export FSS_EXPECTED_ROSTER="capstone_fixtures_digest_chain_mjpeg_jpeg_annexb_rtpplay,capstone_two_sensor_corroborate_alert_orient_handoff_and_idempotency,capstone_fault_injections_lost_ack_crash_cut_points_and_cancel_recovery,capstone_determinism_across_independent_roots"

e2e_cargo_test "fss-cli" "lab_pipeline"

e2e_summary
