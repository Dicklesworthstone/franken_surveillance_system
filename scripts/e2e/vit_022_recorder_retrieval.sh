#!/usr/bin/env bash
# VIT-022 (`fss-vit022-recorder-retrieval-5js5o`):
# Read-only recorder-of-record window retrieval via ONVIF Profile G replay and documented
# vendor playback/export HTTP GET, with VIT-010 signed rights leases, VIT-011 payment-zone
# floor (`PaymentSurfaceKind::RecorderExport`), root-last `CustodyTransferReceipt` naming
# `CustodyOrigin::RecorderOfRecord`, and typed `NotRetainedUpstream` out-of-retention refusal.
#
# No-Claim: certifies pure-Rust loopback ONVIF Profile G SOAP + RTSP `Range: clock=...` and
# vendor HTTP GET retrieval, byte-exact custody, and fault/refusal containment against local
# loopback fixtures; does not claim physical customer NVR hardware qualification.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_022_recorder_retrieval.sh"
e2e_init "vit_022_recorder_retrieval" "fss-vit022-recorder-retrieval-5js5o" "$@"

export FSS_EXPECTED_ROSTER="vit022_onvif_profile_g_loopback_byte_exact_custody_and_idempotent_replay,vit022_vendor_playback_export_loopback_and_out_of_retention_not_retained_upstream,vit022_gates_readonly_stale_generation_rights_payment_and_hygiene_fail_closed,vit022_truncation_corruption_widened_range_and_redirect_refuse_root_publication"
e2e_cargo_test "fss-reference" "vit_022_recorder_retrieval"

export FSS_EXPECTED_ROSTER="vit022_cli_check_retrieval_admits_onvif_profile_g_and_vendor_export_deterministically,vit022_cli_check_retrieval_refuses_control_paths_rights_denials_and_payment_floor_gaps,vit022_cli_check_retrieval_never_echoes_credentials_or_unknown_fields_in_diagnostics"
e2e_cargo_test "fss-cli" "vit_022_recorder_retrieval_cli_e2e_contract"

e2e_summary
