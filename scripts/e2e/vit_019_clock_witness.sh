#!/usr/bin/env bash
# VIT-019 (`fss-vit019-clock-witness-r6d9t`):
# Site clock witness, FLDT-shaped `ClockEvidence` UTC interval mapping for both probe receipts
# and multi-segment retained windows, labeled camera/NVR clock disagreement (never tightening
# the node witness), and simulated clock-step / monotonic-regression discontinuity fencing.
#
# No-Claim: certifies pure-Rust loopback UDP SNTP exchange, monotonic/wall correlation, slew vs
# step discontinuity reporting, and FLDT `ClockEvidence` projection on local loopback fixtures;
# does not claim authenticated NTS/PTP time servers or camera exposure-time calibration.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_019_clock_witness.sh"
e2e_init "vit_019_clock_witness" "fss-vit019-clock-witness-r6d9t" "$@"

export FSS_EXPECTED_ROSTER="vit019_loopback_ntp_probe_receipt_and_retained_window_emit_fldt_clock_evidence,vit019_lying_camera_and_nvr_claims_surface_labeled_disagreement_without_tightening_window,vit019_simulated_clock_step_and_monotonic_regression_reported_as_discontinuity_and_fenced,vit019_stale_generation_malformed_bounds_and_hygiene_fail_closed"
e2e_cargo_test "fss-reference" "vit_019_clock_witness_e2e"

export FSS_EXPECTED_ROSTER="vit019_cli_check_clock_admits_ntp_witnessed_probes_and_surfaces_lying_vendor_without_narrowing,vit019_cli_check_clock_refuses_missing_witness_excess_uncertainty_and_duplicate_source,vit019_cli_check_clock_never_echoes_credentials_or_unknown_fields_in_diagnostics"
e2e_cargo_test "fss-cli" "vit_019_clock_check_e2e_contract"

e2e_summary
