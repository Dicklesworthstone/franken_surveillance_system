#!/usr/bin/env bash
# FSS-054 (fss-x4a.12.3): Bounded pure-Rust scalar reference decode engine e2e.
# Runs the H.264 and H.265 bounded decode engine contract suites (bit-exact offline FFmpeg oracle
# parity, v1/v2 tile generation pinning, determinism, mid-stream cooperative cancellation, pre/post
# stale-generation fencing, deterministic work budgets, authorization refusal, laboratory-digest
# quarantine, malformed-bitstream fail-closed handling, and INV-010 lineage receipts) through the
# standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_054_bounded_decode_engine.sh"
e2e_init "fss_054_bounded_decode_engine" "fss-x4a.12.3" "$@"
export FSS_EXPECTED_ROSTER="h264_ffmpeg_oracle_bit_exact_and_deterministic,h264_mid_stream_cancellation_drain,h264_fault_stale_budget_authority_quarantine,h265_ffmpeg_oracle_bit_exact_and_tile_generation,h265_mid_stream_cancellation_drain,h265_fault_stale_budget_authority_quarantine"
e2e_cargo_test "fss-codec-h264" "bounded_decode_engine_contract"
e2e_cargo_test "fss-codec-h265" "bounded_decode_engine_contract"
e2e_summary
