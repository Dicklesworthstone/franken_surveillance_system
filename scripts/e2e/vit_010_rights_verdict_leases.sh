#!/usr/bin/env bash
# VIT-010 (`fss-vit-je36t.10`):
# Consume Ed25519-signed FLDT `FootageRightsProfile` verdict leases as capability authority
# across all 8 non-transitive use contexts (`collect`, `persist`, `local_inference`,
# `archive_egress`, `identity_bearing_analytics`, `audio`, `annotation`, `disclosure`),
# Plan Decision D4 (`cross_property_same_tenant` fail-closed pending F9; `cross_tenant`
# unconditionally forbidden), evidence binding (`policy_epoch` + `decision_key`), and
# canonical `fss site check-rights` CLI proof.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/vit_010_rights_verdict_leases.sh"
e2e_init "vit_010_rights_verdict_leases" "fss-vit-je36t.10" "$@"

export FSS_EXPECTED_ROSTER="vit010_ed25519_signed_leases_admit_all_eight_contexts_and_bind_evidence,vit010_default_deny_non_transitivity_and_forbidden_unresolved_cite_constraints,vit010_plan_d4_cross_property_pending_f9_and_cross_tenant_forbidden,vit010_signature_keyring_expiry_generation_manifest_ref_notice_owner_and_excluded_zone_refusals,vit010_duplicate_malformed_bounds_and_pan_credential_media_hygiene_fail_closed"
e2e_cargo_test "fss-reference" "vit_010_rights_lease_contract"

export FSS_EXPECTED_ROSTER="vit010_cli_check_rights_admits_signed_leases_binds_evidence_and_selects_subset,vit010_cli_check_rights_refuses_missing_forbidden_unresolved_d4_cross_tenant_expired_and_bad_sig,vit010_cli_check_rights_never_echoes_secrets_credentials_pans_or_raw_media_in_diagnostics"
e2e_cargo_test "fss-cli" "vit_010_rights_lease_e2e_contract"

e2e_summary
