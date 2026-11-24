#!/usr/bin/env bash
# North Star Scenario NS-5 (`fss-x4a.5.58.5`):
# Prove manual drone-assisted calibration publishes a valid certificate or residual-backed rejection.
#
# Exercises:
#   1. Deterministic geometry/time-offset/skew/covariance/tie-break/degeneracy property tests,
#      complete 20-step manual drone capture + DJI Flip NEG-001 + SRT GPS-redacted import +
#      offline lab SfM metric/scale-warp + FSS-097 twin localization + FSS-098 coverage/overclaim +
#      FSS-091 separate authorized activation/invalidators/rollback/journal-replay proof matrix,
#      byte-identical repeatability, cancellation cut-points, and standalone tamper/expiry/basis/
#      lock-breach/leak verifier (`ns_5_manual_drone_calibration_contract`).
#   2. Real compiled `fss` CLI binary E2E (`fss calibration prove-ns5` + `fss calibration verify-ns5`
#      + fail-closed unauthorized/budget/pressure/sensitive-zero-echo/expiry/basis/tamper refusals
#      via `ns_5_manual_drone_calibration_cli_e2e_contract`).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/ns_5_manual_drone_calibration.sh"
e2e_init "ns_5_manual_drone_calibration" "fss-x4a.5.58.5" "$@"

export FSS_EXPECTED_ROSTER="ns5_property_geometry_time_covariance_tiebreak_and_degeneracy_matrix,ns5_full_20_step_matrix_deterministic_repeatability_and_standalone_verify,ns5_standalone_verifier_rejects_tamper_expiry_basis_drift_orphan_and_lock_breach"
e2e_cargo_test "fss-reference" "ns_5_manual_drone_calibration_contract"

if [[ -n "${RCH_WORKER:-}" ]]; then
  rch workers probe "${RCH_WORKER}" >/dev/null 2>&1 || true
fi

export FSS_EXPECTED_ROSTER="ns5_cli_prove_and_verify_root_last_bundle_and_refuse_faults"
e2e_cargo_test "fss-cli" "ns_5_manual_drone_calibration_cli_e2e_contract"

e2e_summary
