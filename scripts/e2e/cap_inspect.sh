#!/usr/bin/env bash
# scripts/e2e/cap_inspect.sh
# End-to-end runner for the CAP- DOCTOR0 read-only inspection contracts (fss-2h5zq.67).
#
# Runs the four inspect contract test targets through the shared harness in scripts/e2e/lib.sh
# (e2e_init / e2e_cargo_test / e2e_summary). Every corpus in those targets prints one CAPLOG
# record whose verdict, expected, and observed values are computed from its checks; lib.sh turns
# each record into one JSON-lines step, and a failed step, a malformed record, a target without
# any record, or a non-zero cargo exit fails the run. Nothing here patches or overrides lib.sh.
#
# Usage: scripts/e2e/run.sh scripts/e2e/cap_inspect.sh [--only <target-or-step>] [--verbose] [--keep-tmp]
#        (the parent runner judges the run from its log; --list goes to the script directly)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"

e2e_init "cap_inspect" "fss-2h5zq.67" "$@"

# Pinned default-run rosters for each inspect contract target. Each target also contains one
# `#[ignore]`d unprivileged-uid 0o555 filesystem test (`*_read_only_filesystem_copy`) that
# default `cargo test` skips (0o555 does not block CAP_DAC_OVERRIDE under root); excluding those
# four ignored tests keeps the pinned rosters aligned with live `e2e_cargo_test` execution.
_SPOOL_ROSTER=(
    spool_differential_clean
    spool_differential_orphaned_staging
    spool_differential_corrupt_object
    spool_differential_foreign_entries
    spool_differential_symlink_entry
    spool_differential_legacy_spool
    spool_differential_missing_layout
    spool_limits_n_and_n_plus_one
    spool_limit_10k_orphaned_entries
    spool_read_only_tree_digest_proof
    spool_read_only_no_lock_created
    spool_read_only_recording_io_proof
    spool_read_only_copy_unprivileged
    spool_read_verified_payload_lock_free
)
_LOCAL_ROSTER=(
    local_cut_point_enumeration
    local_differential_clean
    local_cut_after_children_verified
    local_cut_after_manifest_body
    local_cut_after_root_temp_write
    local_cut_after_root_rename
    local_differential_corrupt_root_record
    local_differential_foreign_entries_and_symlinks
    local_differential_redundant_temp
    local_differential_legacy_spool
    local_differential_interrupted_migration
    local_differential_missing_layout
    local_limits_n_and_n_plus_one
    local_limit_10k_orphaned_entries
    local_read_only_tree_digest_proof
    local_read_only_no_lock_created
    local_read_only_recording_io_proof
    local_read_only_copy_unprivileged
    local_writer_detection_proc_locks_real_publisher
    local_writer_detection_held_and_released
    local_writer_detection_probe_race
    local_writer_detection_lock_table_cases
    local_writer_detection_lock_symlink_or_dir
    local_writer_detection_round3_cases
    local_read_verified
    linkage_after_root_durable_differential
    linkage_unbacked_claim_differential
    local_inspect_linkage
    linkage_read_only_recording_io_proof
)
_DURABLE_ROSTER=(
    durable_append_phase_enumeration
    durable_differential_clean
    durable_phase_BodyWrite
    durable_phase_BodySync
    durable_phase_CommitWrite
    durable_phase_CommitSync
    durable_phase_ReconcileRead
    durable_phase_ReconcileTruncate
    durable_phase_ReconcileSync
    durable_phase_ReconcileSeek
    durable_differential_foreign_trailing_bytes
    durable_limits_n_and_n_plus_one
    durable_oversize_journal_rejected_before_read
    durable_missing_journal
    durable_invalid_layout
    durable_read_only_tree_digest_proof
    durable_read_only_recording_io_proof
    durable_read_only_copy_unprivileged
)
_EFFECT_JOURNAL_ROSTER=(
    effect_journal_differential_clean
    effect_journal_differential_indeterminate_lost_ack
    effect_journal_differential_failed
    effect_journal_differential_cancelled
    effect_journal_differential_all_obligation_states
    effect_journal_differential_foreign_trailing_bytes
    effect_journal_limits_n_and_n_plus_one
    effect_journal_oversize_journal_rejected_before_read
    effect_journal_missing_journal
    effect_journal_invalid_layout
    effect_journal_read_only_tree_digest_proof
    effect_journal_read_only_recording_io_proof
    effect_journal_read_only_copy_unprivileged
)

# A CAPLOG step can be emitted by a differently named Rust test. Replay
# the entire owning target once and require its complete pinned roster.
run_inspect_target() {
    local crate="$1" target="$2" step
    shift 2
    if [[ "$_E2E_LIST" == 1 ]]; then
        printf '%s\n' "$target"
        return 0
    fi
    for step in "$target" "$@"; do
        if _e2e_step_matches_only "$step"; then
            FSS_EXPECTED_ROSTER="$(IFS=,; printf '%s' "$*")" _E2E_ONLY="$target" \
                e2e_cargo_test "$crate" "$target"
            return
        fi
    done
}

run_inspect_target fss-object spool_inspect_contract "${_SPOOL_ROSTER[@]}"
run_inspect_target fss-publication local_inspect_contract "${_LOCAL_ROSTER[@]}"
run_inspect_target fss-ledger durable_inspect_contract "${_DURABLE_ROSTER[@]}"
run_inspect_target fss-reference effect_journal_inspect_contract "${_EFFECT_JOURNAL_ROSTER[@]}"

e2e_summary
