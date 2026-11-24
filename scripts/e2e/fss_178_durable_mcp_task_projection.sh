#!/usr/bin/env bash
# FSS-178 (fss-x4a.25.3): Durable application-owned task projection over MCP.
# Runs the fss-runtime fss_178_durable_mcp_task_projection_contract suite (application-owned
# hash-chained canonical journal, compare-and-append fencing, idempotency conflict refusal,
# cooperative cancel vs non-cooperative drain Indeterminate -> ReconciledTerminal, panic
# quarantine, cold restart recovery + rollback pin + corruption + ambiguous-write poisoning,
# cross-principal isolation + privacy redaction preserving protected possible worlds,
# non-truncating output ceiling pagination, budget pressure/overdraft, non-durable advisory
# progress, 32-seed differential oracle parity, and projection/audit tamper verification)
# plus schema/digest-domain validation through the standard structured JSON-lines E2E harness.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_178_durable_mcp_task_projection.sh"
e2e_init "fss_178_durable_mcp_task_projection" "fss-x4a.25.3" "$@"
export FSS_EXPECTED_ROSTER="fss178_nominal_lifecycle_checkpoints_obligations_and_projection,fss178_idempotency_conflicts_stale_fences_basis_epochs_and_secrets,fss178_cooperative_cancel_vs_noncooperative_drain_indeterminate_reconcile,fss178_panic_quarantine_and_domain_failure_orthogonal_states,fss178_cold_restart_recovery_rollback_corruption_and_ambiguous_write_poison,fss178_principal_isolation_privacy_redaction_and_protected_worlds_invariance,fss178_non_truncating_output_ceiling_budget_pressure_and_advisory_progress,fss178_randomized_32_seed_differential_oracle_parity_and_tamper_detection"
e2e_cargo_test "fss-runtime" "fss_178_durable_mcp_task_projection_contract"
e2e_step "schema_and_digest_domain_validate" -- python3 scripts/schema_validate.py
e2e_expect_exit "schema_and_digest_domain_validate" 0
e2e_summary
