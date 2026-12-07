#!/usr/bin/env bash
# FSS-121 (`fss-x4a.12.20`) E2E verification: registered media pressure degradation ladder
# across both fss-core and fss-tensor (ordered 6-rung ladder across H.264/H.265/MJPEG contracts,
# ordered derived shedding, INV-040 five non-droppable protected source custody classes through
# Rung 4, mandatory coverage-gap witness on Rung 4/5, policy floor enforcement, single-step
# hysteresis/dwell recovery, 128-seed metamorphic monotonicity/permutation/DEP-INV-009
# absent-accelerator campaign, canonical receipts, and malformed/duplicate/conflict/reorder/
# clock-regression/stale-gen/stale-telemetry/budget/cancel/crash-restart/indeterminate/
# quarantine faults).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_121_media_pressure_ladder.sh"

e2e_init "fss_121_media_pressure_ladder" "fss-x4a.12.20" "$@"

FSS_EXPECTED_ROSTER="fss_121_ordered_six_rung_ladder_and_work_admission_matrix,fss_121_hysteresis_dwell_and_metamorphic_monotonicity,fss_121_faults_malformed_duplicate_reorder_clock_stale_cancel_crash_restart" \
  e2e_cargo_test "fss-core" "fss_121_media_pressure_ladder"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "fss_121_media_pressure_ladder_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked --manifest-path "$ROOT/Cargo.toml" -q -p fss-tensor --test fss_121_media_pressure_ladder_contract -- --nocapture
e2e_expect_exit "fss_121_media_pressure_ladder_contract" 0

e2e_summary
