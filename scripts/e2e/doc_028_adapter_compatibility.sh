#!/usr/bin/env bash
# DOC-028 (`fss-x4a.5.28`):
# Exact-tuple compatibility claims, expiry, drift detection, shadow/quarantine lifecycle,
# authorized upgrade/rollback, lossless v1->v2 migration, crash/cancellation recovery,
# privacy projection, resource pressure, zero credential/PAN echo, and safe standards alternatives.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_028_adapter_compatibility.sh"
e2e_init "doc_028_adapter_compatibility" "fss-x4a.5.28" "$@"

export FSS_EXPECTED_ROSTER="doc028_registry_parity_exact_tuple_admission_and_orthogonality,doc028_drift_quarantine_declared_degraded_expiry_and_standards_alternatives,doc028_bounds_malformed_wildcards_aliases_privacy_and_zero_cred_echo,doc028_durable_store_shadow_promote_rollback_idempotency_and_migration,doc028_cancellation_cutpoints_torn_tail_and_crash_restart_recovery"
e2e_cargo_test "fss-reference" "doc_028_adapter_compatibility_contract"

export FSS_EXPECTED_ROSTER="doc028_cli_register_evaluate_drift_degraded_shadow_promote_and_rollback,doc028_cli_migration_operator_redaction_crash_recovery_and_zero_cred_echo"
e2e_cargo_test "fss-cli" "doc_028_adapter_compat_cli_e2e_contract"

e2e_summary
