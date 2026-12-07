#!/usr/bin/env bash
# QL-ARCHIVE-001 (archive half) — multipart idempotency/reconciliation & archive process contracts.
#
# Runs the fss-object multipart/uploader/journal/recovery/restore contract suites (FSS-063/064/068/069),
# durable fss-ledger and root-last fss-publication contracts (SLO-INGEST-001 / SLO-ARCHIVE-001),
# fss-reference backup and native S3 loopback contracts, and cold-process fss-archive CLI contracts
# over on-disk state and bounded loopback S3 fixtures: no external provider is contacted. Individual
# files gate themselves with `cfg(target_os = "linux")` where the fixture needs Linux semantics so
# the lane stays portable across native hosts.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

"${RUN[@]}" cargo --offline test --locked -q -p fss-object \
  --test atp_lifecycle_contract \
  --test bounded_spool_read_contract \
  --test completion_observation_contract \
  --test durable_upload_contract \
  --test effect_journal_contract \
  --test encryption_family \
  --test fss_068_incident_retrieval_contract \
  --test fss_069_restore_fault_matrix_contract \
  --test incident_retrieval_contract \
  --test manifest_body_corruption \
  --test manifest_input_bounds \
  --test model_license_policy_contract \
  --test model_manifest_contract \
  --test model_package_contract \
  --test multipart_family \
  --test object_defects \
  --test oracle_family \
  --test planner_family \
  --test provider_property_family \
  --test provider_root_integrity \
  --test recovered_upload_authority \
  --test remote_eventual_consistency_contract \
  --test restore_fault_matrix_contract \
  --test retrieval_observation_contract \
  --test spool_deletion_removal \
  --test spool_inspect_contract \
  --test spool_read_budget \
  --test spool_verified_recovery \
  --test staging_spool_contract \
  --test staging_spool_io_faults \
  --test staging_spool_review607 \
  --test tombstone_contract \
  --test upload_journal_namespace \
  --test uploader_family \
  --test uploader_source_contract \
  --test xfer_invariants_proof_contract

# Durable ledger crash, repair, authority, oracle & SLO-INGEST-001 (`fss-x4a.30.56`, GATE-040) contracts:
"${RUN[@]}" cargo --offline test --locked -q -p fss-ledger \
  --test crash_defects_contract \
  --test durable_batch_id_reuse_contract \
  --test durable_inspect_contract \
  --test durable_world_fact_authority_contract \
  --test ledger_oracle_contract \
  --test ledger_oracle_review567 \
  --test ledger_repair_contract \
  --test slo_ingest_001_qualification_contract \
  --test test_ledger_crash_001_proof_family

# Root-last publication, custody audit, crash-harness, replay & SLO-ARCHIVE-001 (`fss-x4a.30.65`, GATE-040) contracts:
"${RUN[@]}" cargo --offline test --locked -q -p fss-publication \
  --test authority_custody_contract \
  --test custody_audit_contract \
  --test doctor0_inspect_contract \
  --test doctor0_open_regression \
  --test local_discard_orphaned_staging \
  --test local_inspect_contract \
  --test local_publication_differential \
  --test local_publication_io_faults \
  --test local_recovery_single_scan \
  --test local_scoped_publication \
  --test lock_lifetime_contract \
  --test packet_replay_format_family \
  --test pinned_closure_contract \
  --test pinned_metadata_contract \
  --test pinned_namespace_contract \
  --test process_death_crash_harness \
  --test publication_defects \
  --test r66_probes \
  --test replay_bundle_contract \
  --test root_last_publication_contract \
  --test root_ledger_linkage_contract \
  --test root_publication_gate \
  --test root_publication_review568 \
  --test slo_archive_001_qualification_contract \
  --test tombstone_indeterminate

"${RUN[@]}" cargo --offline test --locked -q -p fss-reference \
  --test deployment_backup_contract \
  --test s3_upload_native_contract \
  --test s3_retrieval_native_contract

"${RUN[@]}" cargo --offline test --locked -q -p fss-cli \
  --test deployment_backup_cli \
  --test archive_s3_upload_process \
  --test archive_s3_verification_process \
  --test archive_operator_process \
  --test archive_pin_process \
  --test archive_replay_process \
  --test archive_upload_journal_cli \
  --test archive_work_process \
  --test upload_inspect_cli_contract
