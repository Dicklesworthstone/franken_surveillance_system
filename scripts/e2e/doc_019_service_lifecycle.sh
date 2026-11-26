#!/usr/bin/env bash
# DOC-019 (fss-x4a.5.19): Cross-platform service & daemon lifecycle E2E qualification.
# Exercises install/start/stop/status/restart, supervised foreground mode, region-aware
# shutdown with QuiescenceProof, bounded drain with honest Indeterminate + INV-006 notes,
# exclusive LeaseRegistry fencing, dirty crash recovery preserving root-last publication,
# bounded secret-free log rotation, resource limits, non-root user permissions, forward
# config-generation migration, and SVLC v1 binary checkpoint determinism & tamper refusal.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_019_service_lifecycle.sh"
e2e_init "doc_019_service_lifecycle" "fss-x4a.5.19" "$@"
export FSS_EXPECTED_ROSTER="doc_019_cross_platform_lifecycle_foreground_rotation_and_migration,doc_019_all_security_fault_crash_indeterminate_and_pressure_families,doc_019_svlc_checkpoint_determinism_and_tamper_refusal"
e2e_cargo_test "fss-runtime" "doc_019_service_lifecycle"

export FSS_EXPECTED_ROSTER="doc_019_cli_validate_and_render_all_five_platforms_deterministically,doc_019_cli_refuses_security_violations_injection_and_credential_leaks,doc_019_cli_inspect_checkpoint_verifies_svlc_v1_and_refuses_tampering"
e2e_cargo_test "fss-cli" "doc_019_service_cli_e2e_contract"

e2e_summary
