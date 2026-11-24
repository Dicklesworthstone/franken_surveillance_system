#!/usr/bin/env bash
# FSS-180 (fss-x4a.25.5): Prohibit generic shell/SQL/vendor/codec/model/drone/raw-fs MCP escape hatches.
# Exercises the fss-runtime fss_180_no_mcp_escape_hatches_contract suite (closed-world 14-operation
# allowlist, all 7 prohibited escape-hatch families across surface registration and smuggled invocation
# arguments, idempotency conflict refusal, stale basis/epoch/clock/secret/ambient-authority refusals,
# tainted control-text escalation refusal, privacy redaction preserving protected possible worlds,
# non-truncating output ceiling, budget pressure/overdraft, cooperative cancel/indeterminate/reconcile/
# quarantine, cold-reopen hash-chain/rollback/corruption faults, and 32-seed differential oracle parity),
# plus the live repository MCP surface auditor (`scripts/mcp_escape_hatch_audit.py`) and schema validator.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_180_no_mcp_escape_hatches.sh"
e2e_init "fss_180_no_mcp_escape_hatches" "fss-x4a.25.5" "$@"
export FSS_EXPECTED_ROSTER="fss180_closed_world_allowlist_and_all_7_escape_classes_refused,fss180_idempotency_conflict_stale_basis_epochs_clock_and_redaction,fss180_tainted_control_text_and_confused_deputy_escalation_refused,fss180_privacy_redaction_output_ceiling_and_budget_pressure,fss180_cancellation_drain_indeterminate_reconcile_and_quarantine,fss180_cold_reopen_hash_chain_rollback_pin_and_corruption_faults,fss180_32_seed_adversarial_differential_oracle_parity"
e2e_cargo_test "fss-runtime" "fss_180_no_mcp_escape_hatches_contract"
e2e_step "mcp_escape_hatch_audit_self_test" -- python3 scripts/mcp_escape_hatch_audit.py --self-test
e2e_expect_exit "mcp_escape_hatch_audit_self_test" 0
e2e_step "mcp_escape_hatch_audit_live_repo" -- python3 scripts/mcp_escape_hatch_audit.py --audit-repo
e2e_expect_exit "mcp_escape_hatch_audit_live_repo" 0
e2e_step "schema_and_digest_domain_validate" -- python3 scripts/schema_validate.py
e2e_expect_exit "schema_and_digest_domain_validate" 0
e2e_summary
