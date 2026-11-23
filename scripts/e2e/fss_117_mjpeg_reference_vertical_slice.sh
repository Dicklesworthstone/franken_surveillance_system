#!/usr/bin/env bash
# FSS-117 (fss-x4a.12.16): Safe JPEG/MJPEG reference decoder vertical slice e2e.
# Runs the bounded MJPEG vertical slice contract suite (baseline & progressive luma/RGB oracle
# parity, immutable generation pinning, concatenated-stream byte-span lineage, mid-stream
# cooperative cancellation, truncation/malformed recovery, stale-generation fencing, work/picture
# budgets, authorization refusal, laboratory-digest refusal, quarantine, indeterminate fencing,
# and INV-010 lineage/drain receipts) plus existing MJPEG codec suites through the structured E2E
# harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_117_mjpeg_reference_vertical_slice.sh"
e2e_init "fss_117_mjpeg_reference_vertical_slice" "fss-x4a.12.16" "$@"
export FSS_EXPECTED_ROSTER="mjpeg_oracle_luma_rgb_and_generation_pinning,mjpeg_stream_cancel_truncation_and_malformed_recovery,mjpeg_fault_authority_stale_budget_quarantine_indeterminate"
e2e_cargo_test "fss-codec-mjpeg" "bounded_mjpeg_vertical_slice_contract"
e2e_summary
