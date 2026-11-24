#!/usr/bin/env bash
# FSS-080 (fss-x4a.15.5): Pure-Rust perception held-out evaluation harness.
# Proves zero dev/cal->held-out leakage across clip/session/scene, pre-registered frozen
# thresholds, all 9 security/benign/replay/degraded slices, exact AUPRC/recall LCB/FAR/ECE/Brier,
# RISK-007 cheap-stage miss & RISK-008 model-call cost accounting, and checkpoint recovery.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_080_perception_eval_harness.sh"
e2e_init "fss_080_perception_eval_harness" "fss-x4a.15.5" "$@"
export FSS_EXPECTED_ROSTER="fss_080_full_9_slice_held_out_campaign,fss_080_refuses_leakage_and_invalid_eval_conditions,fss_080_checkpoint_recovery_cancel_drain_and_metrics"
e2e_cargo_test "fss-model-ir" "fss_080_perception_eval_harness"
e2e_summary
