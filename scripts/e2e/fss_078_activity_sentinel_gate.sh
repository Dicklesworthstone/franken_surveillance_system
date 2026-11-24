#!/usr/bin/env bash
# FSS-078 (fss-x4a.15.3): Deterministic activity and sentinel gate e2e.
# Runs the fss-twin fss_078_activity_sentinel_gate suite:
# - Real BackgroundModel + ForegroundFrame + ScreeningMonitor composition proving quiet-frame
#   inference savings with explicit non-absence-certifying skip decisions, motion + post-activity
#   burst admission, fixed-phase frame sentinel immunity to motion phase shift, monotonic time
#   sentinel, and slow/camouflaged subthreshold intruder capture (RISK-007 / OPEN-006);
# - Conservative ComparisonBudgetFallback (never fabricates zero motion on budget exhaustion),
#   health-change admission (dark/freeze/mask-change/gap), acknowledgement enforcement (unacked
#   work stays due; stale/forged tokens fail closed), and FSS-121 pressure shedding of optional
#   bursts while protecting sentinels, owner floors, and incident-critical frames;
# - 12 fault & lifecycle classes (unauthorized, missing pre-gate privacy mask INV-054, ContractBasis
#   mismatch, INV-032 lab-digest refusal, malformed frame/digest mismatch, idempotency replay vs
#   conflict, out-of-order sequence & clock skew, stale generation, cooperative cancel+drain,
#   crash/restart canonical checkpoint round-trip & tamper/version refusal, quarantine &
#   indeterminate fencing, and secret/pixel-free JSONL receipts).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_078_activity_sentinel_gate.sh"
e2e_init "fss_078_activity_sentinel_gate" "fss-x4a.15.3" "$@"
export FSS_EXPECTED_ROSTER="fss_078_dual_sentinel_motion_burst_camouflaged_recall_and_hash_chain,fss_078_budget_fallback_health_changes_ack_enforcement_and_pressure_shedding,fss_078_faults_privacy_mask_authority_stale_idempotency_cancel_crash_restart_quarantine"
e2e_cargo_test "fss-twin" "fss_078_activity_sentinel_gate"
e2e_summary
