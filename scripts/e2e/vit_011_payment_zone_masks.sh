#!/usr/bin/env bash
# VIT-011 (`fss-vit-je36t.11`):
# Source-side payment-zone mask attestation across all six fixed-camera surfaces
# (`main_stream`, `substream`, `snapshot`, `recorder_export`, `local_recording`, `failover`)
# plus defense-in-depth integer decode masking and canonical `fss site check-payment` CLI proof.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_011_payment_zone_masks.sh"
e2e_init "vit_011_payment_zone_masks" "fss-vit-je36t.11" "$@"

export FSS_EXPECTED_ROSTER="vit011_complete_six_surface_attestation_and_json_roundtrip_admits_site,vit011_missing_even_one_surface_or_ui_overlay_or_failed_optical_check_refuses_naming_surface,vit011_missing_stale_expired_or_route_mismatched_refused_even_with_valid_decode_mask,vit011_duplicate_malformed_pan_and_credential_hygiene_fail_closed,vit011_decode_masks_defense_in_depth_outward_rounding_and_requires_source_attestation"
e2e_cargo_test "fss-reference" "vit_011_payment_zone_contract"

export FSS_EXPECTED_ROSTER="vit011_cli_check_payment_admits_complete_attestation_and_selected_subset,vit011_cli_check_payment_refuses_missing_surface_ui_overlay_stale_and_empty_even_with_decode_mask,vit011_cli_check_payment_never_echoes_pan_or_credentials_in_diagnostics"
e2e_cargo_test "fss-cli" "vit_011_payment_zone_e2e_contract"

e2e_summary
