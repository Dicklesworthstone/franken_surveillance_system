#!/usr/bin/env bash
# CAP- DOCTOR (fss-2h5zq.58):
# Runs the real-root doctor integration suite through the standard E2E harness,
# recording one CAPLOG step per crash-matrix sub-root plus handcrafted root,
# foreign-byte same-file plan-digest, corrupt-history, bounded-limit, and
# concurrent-writer steps with before/after tree digests proving read-only
# invariance on every doctor invocation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/cap_doctor.sh"
e2e_init "cap_doctor" "fss-2h5zq.58" "$@"
# Every handcrafted, crash-matrix slug (29 rows), foreign/corrupt, limit, and writer step must
# report; a missing record is a failure, not a silent skip.
_CAP_DOCTOR_ROSTER=(
  doctor_no_root_design_only
  doctor_handcrafted_clean
  doctor_handcrafted_incomplete_tail
  doctor_handcrafted_orphaned_staging
  doctor_handcrafted_broken_root
  doctor_handcrafted_pending_root
  doctor_handcrafted_indeterminate_obligation
  doctor_handcrafted_incomplete_import
  doctor_handcrafted_empty_dir
  doctor_handcrafted_random_dir
  doctor_handcrafted_unreadable
  doctor_slug_publish_after_children_verified
  doctor_slug_publish_after_manifest_body
  doctor_slug_publish_after_root_temp_write
  doctor_slug_publish_after_root_rename
  doctor_slug_ledger_after_root_durable
  doctor_slug_append_body_write
  doctor_slug_append_body_sync
  doctor_slug_append_commit_write
  doctor_slug_append_commit_sync
  doctor_slug_append_reconcile_read
  doctor_slug_append_reconcile_truncate
  doctor_slug_append_reconcile_sync
  doctor_slug_append_reconcile_seek
  doctor_slug_effect_lost_ack
  doctor_slug_effect_after_commit_before_dispatch
  doctor_slug_cancel_deployment_open
  doctor_slug_cancel_stage_objects
  doctor_slug_cancel_stage_manifest
  doctor_slug_cancel_publish_root
  doctor_slug_cancel_publish_event
  doctor_slug_cancel_append_batch
  doctor_slug_cancel_evaluate_policy
  doctor_slug_cancel_dispatch_alert
  doctor_slug_cancel_compile_situation
  doctor_slug_cancel_seal_handoff
  doctor_slug_cancel_after_children_verified
  doctor_slug_cancel_after_manifest_body
  doctor_slug_cancel_after_root_temp_write
  doctor_slug_cancel_after_root_rename
  doctor_foreign_trailing_bytes_same_file_plan_digest
  doctor_corrupt_history_owner_action
  doctor_limit_oversize_journal
  doctor_limit_10k_orphans_truncated
  doctor_limit_scan_over_budget
  doctor_concurrent_writer_proc_locks
)
FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "${_CAP_DOCTOR_ROSTER[*]}")"
export FSS_EXPECTED_ROSTER
e2e_cargo_test "fss-cli" "doctor_real_root"
e2e_summary
