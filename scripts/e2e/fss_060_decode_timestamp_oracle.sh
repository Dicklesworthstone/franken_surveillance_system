#!/usr/bin/env bash
# FSS-060 (fss-x4a.12.9): Decode and RTP/RTCP timestamp differential oracle e2e.
# Runs the H.264 and H.265 decode_timestamp_differential_oracle suites (bit-exact sealed offline
# FFmpeg .sha256 parity across B-frame pyramids, POC wraps, POC1 cycles, open-GOP, LTR, and
# v1/v2 tiles; 32-bit 90 kHz RTP wrap-around via ReorderedRtpClock + SenderReportClock drift
# checks; ErrorOnly and Unexercised visibility; localized pixel/count/timestamp divergences; and
# stale-generation/auth/budget/cancel/indeterminate/quarantine fail-closed enforcement) via the
# standard structured JSON-lines E2E harness.
#
# No-Claim: verifies pure-Rust decode and timestamp differential comparison against committed
# sealed offline FFmpeg manifests; does not invoke live FFmpeg or certify GATE-040 authority.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_060_decode_timestamp_oracle.sh"
e2e_init "fss_060_decode_timestamp_oracle" "fss-x4a.12.9" "$@"
export FSS_EXPECTED_ROSTER="h264_multi_fixture_and_wrapped_rtp_agree,h264_error_only_and_unexercised_distinct,h264_divergence_localization,h264_malformed_manifest_and_lab_refusal,h264_oracle_stale_auth_budget_cancel_quarantine,h265_multi_fixture_and_wrapped_cadence_agree,h265_v1_tile_refusal_main10_and_unexercised,h265_divergence_localization,h265_oracle_stale_auth_lab_cancel_quarantine"
e2e_cargo_test "fss-codec-h264" "decode_timestamp_differential_oracle"
e2e_cargo_test "fss-codec-h265" "decode_timestamp_differential_oracle"
e2e_summary
