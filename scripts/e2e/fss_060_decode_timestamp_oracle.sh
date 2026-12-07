#!/usr/bin/env bash
# FSS-060 (`fss-x4a.12.9`) E2E verification: deterministic decode and RTP/RTCP timestamp
# differential oracle across fss-codec-h264, fss-codec-h265, and fss-container:
#   - H.264/H.265 bit-exact sealed offline FFmpeg .sha256 parity across B-frame pyramids,
#     POC wraps, POC1 cycles, open-GOP, LTR, and v1/v2 tiles; 32-bit 90 kHz RTP wrap-around
#     via ReorderedRtpClock + SenderReportClock drift checks; ErrorOnly and Unexercised
#     visibility; localized pixel/count/timestamp divergences; fail-closed fault matrix.
#   - Fragmented AVC MP4 demux parity, rational i128 tick conversion, B-frame PTS display-order
#     verification, gap-witness preservation, all 6 adversarial divergence classes, cancellation.
#
# No-Claim: verifies pure-Rust decode and timestamp differential comparison against committed
# sealed offline FFmpeg manifests; does not invoke live FFmpeg or certify GATE-040 authority.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_060_decode_timestamp_oracle.sh"

e2e_init "fss_060_decode_timestamp_oracle" "fss-x4a.12.9" "$@"

FSS_EXPECTED_ROSTER="h264_multi_fixture_and_wrapped_rtp_agree,h264_error_only_and_unexercised_distinct,h264_divergence_localization,h264_malformed_manifest_and_lab_refusal,h264_oracle_stale_auth_budget_cancel_quarantine" \
  e2e_cargo_test "fss-codec-h264" "decode_timestamp_differential_oracle"

FSS_EXPECTED_ROSTER="h265_multi_fixture_and_wrapped_cadence_agree,h265_v1_tile_refusal_main10_and_unexercised,h265_divergence_localization,h265_oracle_stale_auth_lab_cancel_quarantine" \
  e2e_cargo_test "fss-codec-h265" "decode_timestamp_differential_oracle"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "fss_060_decode_timestamp_oracle_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-container --test fss_060_decode_timestamp_oracle_contract -- --nocapture
e2e_expect_exit "fss_060_decode_timestamp_oracle_contract" 0

e2e_summary
