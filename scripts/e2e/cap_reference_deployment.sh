#!/usr/bin/env bash
# CAP- LAB ReferenceDeployment (fss-2h5zq.10):
# Runs the ReferenceDeployment contract suite through the standard fail-closed E2E harness,
# recording one CAPLOG step per case: clean cycle + reopen, path independence (anchor, publication,
# handoff), exhaustive PublishCutPoint / LedgerCutPoint / AppendPhase (all 8 variants), lost-ACK
# indeterminate obligation, duplicate alert refusal, lock-order & byte-identical journals,
# atomic LAYOUT, ledger/effect incomplete-tail & sealed-repair recovery, corrupt-history refusal,
# resumed apply after quarantine rename, locked apply refusal, capacity limits, and cancellation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_reference_deployment.sh"
e2e_init "reference_deployment" "fss-2h5zq.10" "$@"

_CAP_REFDEP_ROSTER=(
  open_reopen_clean_cycle
  repeated_payload_roles_retry_after_reopen
  repeated_payload_roles_input_limit
  not_a_deployment_non_empty_without_layout
  path_independence_anchor_publication_handoff
  second_concurrent_open_deployment_locked
  refused_second_open_journals_byte_identical
  ledger_incomplete_tail_truncate_recovery
  recovery_refuses_corrupt_history
  ledger_sealed_repair_quarantine_sidecar
  append_batch_idempotency_and_conflict
  capacity_limits_refusal_names_limit
  simulated_alert_dispatch_and_duplicate_refusal
  cooperative_cancellation_drains
  exported_constants_and_tables_integrity
  publish_cut_after_children_verified
  publish_cut_after_manifest_body
  publish_cut_after_root_temp_write
  publish_cut_after_root_rename
  ledger_cut_after_root_durable
  append_phase_body_write
  append_phase_body_sync
  append_phase_commit_write
  append_phase_commit_sync
  append_phase_reconcile_read
  append_phase_reconcile_truncate
  append_phase_reconcile_sync
  append_phase_reconcile_seek
  lost_ack_indeterminate_after_reopen
  effect_incomplete_tail_truncate
  effect_sealed_repair_and_mismatch
  ledger_resumed_apply_after_quarantine_rename
  locked_apply_refused_untouched
  layout_atomic_ignores_stale_temp
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_REFDEP_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER

e2e_cargo_test "fss-reference" "reference_deployment_contract"
e2e_summary
