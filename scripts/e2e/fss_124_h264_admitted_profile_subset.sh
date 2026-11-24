#!/usr/bin/env bash
# FSS-124 (fss-x4a.12.23): First admitted H.264 profile decoder subset e2e.
# Runs the fss-codec-h264 fss_124_h264_admitted_profile_subset integration suite:
# - Bit-exact FFmpeg offline oracle parity across Constrained Baseline, Main, and High 8-bit 4:2:0
#   progressive fixtures (CAVLC/CABAC, I/P/B reordering, 8x8 DCT, custom scaling matrices, POC 0/1/2);
# - Honest static capability matrix and tier narrowing (High/Main refused cleanly under Baseline tier);
# - Unadmitted profile/tool/level refusals (High 10, High 4:2:2, High 4:4:4, Extended, Interlaced,
#   FMO, Data Partitioning, SP/SI switching slices, lossless bypass, level ceiling) preserving raw
#   source bytes intact with KnowledgeState::NotObservable and certifies_physical_absence == false;
# - FSS-121 media pressure degradation (Rung 5/6 sheds non-incident while protecting incident frames);
# - 12 fault/recovery classes (malformed, unauthorized, privacy refusal, ContractBasis mismatch,
#   INV-032 lab-digest refusal, idempotency replay vs conflict, sequence/clock-skew, stale generation,
#   work/output budget, cooperative cancellation + drain, crash/restart canonical checkpoint parity
#   and tamper/version refusal, quarantine & indeterminate fencing).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_124_h264_admitted_profile_subset.sh"
e2e_init "fss_124_h264_admitted_profile_subset" "fss-x4a.12.23" "$@"
export FSS_EXPECTED_ROSTER="fss_124_admitted_profile_tiers_bit_exact_ffmpeg_oracle_and_capability_matrix,fss_124_unsupported_profiles_tools_level_and_pressure_degradation,fss_124_faults_malformed_authority_privacy_stale_idempotency_cancel_crash_restart_quarantine"
e2e_cargo_test "fss-codec-h264" "fss_124_h264_admitted_profile_subset"
e2e_summary
