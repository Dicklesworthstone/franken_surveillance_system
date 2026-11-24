#!/usr/bin/env bash
# FSS-115 (fss-x4a.12.14): Deterministic fragmented MP4/CMAF writer and reader e2e.
# Runs AVC Baseline/High-B-picture and HEVC Main8 CMAF round-trip, Annex-B extraction,
# bit-determinism, explicit timeline-gap, transactional refusal, byte-level crash-tail
# recovery, cooperative cancellation, and malformed-styp tests through the standard E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_115_fmp4_cmaf.sh"
e2e_init "fss_115_fmp4_cmaf" "fss-x4a.12.14" "$@"
e2e_cargo_test "fss-container" "fmp4_cmaf_roundtrip_contract"
e2e_summary
