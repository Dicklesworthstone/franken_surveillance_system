#!/usr/bin/env bash
# QL-ARCHIVE-001 — Reusable local qualification lane: archive for provider+region (`fss-x4a.29.6`).
#
# Exact scope (`architecture/release_qualification.json`, `architecture/local_qualification.toml`):
#   1. multipart_and_atp_custody         — schema/plane constitution, multipart/uploader/spool, ATP & mailbox custody
#   2. restore_retrievability_and_deletion — restore fault matrix, retrievability, RaptorQ repair, graph-complete deletion & cost cards
#   3. durable_ledger_and_slo            — fss-ledger crash/repair/authority/oracle & SLO-INGEST/ARCHIVE contracts
#   4. root_last_publication_and_crash   — fss-publication root-last, custody audit, doctor0, crash harness & replay
#   5. backup_s3_and_cli_processes       — reference backup/native S3 loopback & cold-process fss-archive CLI contracts
#
# Never contacts external providers or networks (`CARGO_NET_OFFLINE=true`).
# Never upgrades a skipped, unavailable, or failed check into a pass.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-ARCHIVE-001"
LANE_NAME="archive"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/archive.sh [--list] [--receipt-dir DIR]
                                [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                                [--only-static] [--dry-run-missing-prereq]
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_ARCHIVE_RECEIPT_DIR:-${FSS_ARCHIVE_BUNDLE_DIR:-}}"
VERIFY_TARGET=""
ONLY_STATIC=0
ALLOW_STATIC_ONLY=0
SIMULATE_MISSING_PREREQ=0

while (($#)); do
  case "$1" in
    --list) MODE="list"; shift ;;
    --receipt-dir) RECEIPT_DIR="${2:?missing path after --receipt-dir}"; shift 2 ;;
    --verify-receipt) MODE="verify"; VERIFY_TARGET="${2:?missing path after --verify-receipt}"; shift 2 ;;
    --allow-static-only) ALLOW_STATIC_ONLY=1; shift ;;
    --only-static) ONLY_STATIC=1; shift ;;
    --dry-run-missing-prereq) SIMULATE_MISSING_PREREQ=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'QL-ARCHIVE-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
  esac
done

if ((SIMULATE_MISSING_PREREQ)); then
  printf '{"laneId":"%s","status":"unavailable_prerequisite","reason":"simulated_missing_prerequisite","guidance":"install_pinned_toolchain_and_retry"}\n' "$LANE_ID" >&2
  exit 5
fi

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO_CMD=(rustup run "$TOOLCHAIN" cargo --offline)
elif [[ "$MODE" != "run" ]] || command -v cargo >/dev/null 2>&1; then
  CARGO_CMD=(cargo --offline)
else
  printf '{"laneId":"%s","status":"unavailable_prerequisite","reason":"cargo_unavailable","guidance":"provision_pinned_nightly_toolchain"}\n' "$LANE_ID" >&2
  exit 5
fi

STEP_PLAN=()
declare_step() { STEP_PLAN+=("$#" "$@"); }

# 8 ordered steps spanning all 5 registered QL-ARCHIVE-001 pillars (2 static + 6 compiled Rust/CLI steps).
declare_step "arc-01-schema-constitution" "multipart_and_atp_custody" python3 scripts/schema_validate.py
declare_step "arc-02-semantic-plane-isolation" "multipart_and_atp_custody" python3 scripts/semantic_plane_checker.py

declare_step "arc-03-object-multipart-atp-and-mailbox" "multipart_and_atp_custody" \
  "${CARGO_CMD[@]}" test --locked -p fss-object \
    --test atp_journal_bounds \
    --test atp_lifecycle_contract \
    --test bounded_spool_read_contract \
    --test completion_observation_contract \
    --test doc_056_atp_raptorq_mailbox_contract \
    --test durable_upload_contract \
    --test effect_journal_contract \
    --test encryption_family \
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
    --test spool_deletion_removal \
    --test spool_inspect_contract \
    --test spool_read_budget \
    --test spool_verified_recovery \
    --test staging_spool_contract \
    --test staging_spool_io_faults \
    --test staging_spool_review607 \
    --test upload_journal_namespace \
    --test uploader_family \
    --test uploader_source_contract \
    --test xfer_invariants_proof_contract

declare_step "arc-04-restore-retrievability-and-deletion" "restore_retrievability_and_deletion" \
  "${CARGO_CMD[@]}" test --locked -p fss-object \
    --test fss_068_incident_retrieval_contract \
    --test fss_069_restore_fault_matrix_contract \
    --test fss_126_transfer_receipt_journal_contract \
    --test fss_127_object_graph_closure_contract \
    --test fss_128_post_repair_digest_gate_contract \
    --test fss_129_multipath_race_loser_drain_contract \
    --test fss_131_archive_replication_ledger_contract \
    --test fss_133_graph_complete_deletion_contract \
    --test fss_134_archive_decision_cards_contract \
    --test fss_135_independent_reconstruction_contract \
    --test fss_147_model_package_raptorq_atp_activation_contract \
    --test incident_retrieval_contract \
    --test remote_eventual_consistency_contract \
    --test restore_fault_matrix_contract \
    --test retrieval_observation_contract \
    --test tombstone_contract

declare_step "arc-05-durable-ledger-and-slo" "durable_ledger_and_slo" \
  run_multi_cargo \
    test --locked -p fss-ledger \
      --test crash_defects_contract \
      --test durable_batch_id_reuse_contract \
      --test durable_inspect_contract \
      --test durable_world_fact_authority_contract \
      --test ledger_oracle_contract \
      --test ledger_oracle_review567 \
      --test ledger_repair_contract \
      --test test_ledger_crash_001_proof_family \
    :: \
    test --locked -p fss-qual-sim \
      --test slo_ingest_001_qualification_contract \
      --test slo_archive_001_qualification_contract

declare_step "arc-06-root-last-publication-and-crash" "root_last_publication_and_crash" \
  "${CARGO_CMD[@]}" test --locked -p fss-publication \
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
    --test tombstone_indeterminate

declare_step "arc-07-reference-backup-and-s3" "backup_s3_and_cli_processes" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test deployment_backup_contract \
    --test s3_upload_native_contract \
    --test s3_retrieval_native_contract

declare_step "arc-08-archive-cli-processes" "backup_s3_and_cli_processes" \
  "${CARGO_CMD[@]}" test --locked -p fss-cli \
    --test deployment_backup_cli \
    --test archive_s3_upload_process \
    --test archive_s3_verification_process \
    --test archive_operator_process \
    --test archive_pin_process \
    --test archive_replay_process \
    --test archive_upload_journal_cli \
    --test archive_work_process \
    --test upload_inspect_cli_contract \
    -- --test-threads=4

visit_steps() {
  local count index=0
  while (($#)); do
    count="$1"
    shift
    if [[ "$MODE" == "list" ]]; then
      printf '%s\t%s\t%s\n' "$LANE_ID" "$2" "$1"
    elif ((ONLY_STATIC == 0 || index < 2)); then
      run_step "${@:1:count}"
    fi
    shift "$count"
    index=$((index + 1))
  done
}

VERIFIER="$ROOT/scripts/lanes/verify_test_lane.py"
if [[ "$MODE" == "list" ]]; then
  visit_steps "${STEP_PLAN[@]}"
  exit 0
elif [[ "$MODE" == "verify" ]]; then
  exec python3 -B "$VERIFIER" "$LANE_NAME" "$VERIFY_TARGET" "$ALLOW_STATIC_ONLY" "${STEP_PLAN[@]}"
fi

cd "$ROOT"
export CARGO_TERM_COLOR=never

run_multi_cargo() {
  local args=() tok
  for tok in "$@"; do
    if [[ "$tok" == "::" ]]; then
      "${CARGO_CMD[@]}" "${args[@]}" || return $?
      args=()
    else
      args+=("$tok")
    fi
  done
  if ((${#args[@]})); then
    "${CARGO_CMD[@]}" "${args[@]}" || return $?
  fi
}

started_ns="$(python3 -c 'import time; print(time.time_ns())')"
if [[ -z "$RECEIPT_DIR" ]]; then
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-archive")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/archive-steps.jsonl"
: > "$steps_log"
overall_status="passed"

run_step() {
  local step_id="$1"
  local pillar="$2"
  shift 2
  local log_name="${step_id}.log"
  local log_path="$RECEIPT_DIR/$log_name"
  local t0 t1 dur_ms rc status digest

  t0="$(python3 -c 'import time; print(time.time_ns())')"
  set +e
  "$@" > "$log_path" 2>&1
  rc=$?
  if ((rc == 0)); then
    python3 -B "$VERIFIER" check-log "$log_path" "$@"
    rc=$?
  fi
  set -e
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  digest="sha256:$(python3 -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$log_path")"

  if ((rc == 0)); then
    status="passed"
  else
    status="failed"
    overall_status="failed"
  fi

  python3 - "$records" "$steps_log" "$LANE_ID" "$step_id" "$pillar" "$status" "$digest" "$log_name" "$dur_ms" "$@" <<'PY'
import json, os, pathlib, sys
rec_path, step_path, lane_id, step_id, pillar, status, digest, log_name, dur_ms = sys.argv[1:10]
argv = sys.argv[10:]
with pathlib.Path(rec_path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({"id": step_id, "status": status, "outputDigest": digest, "argv": argv}, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
with pathlib.Path(step_path).open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({
        "laneId": lane_id,
        "stepId": step_id,
        "pillar": pillar,
        "status": status,
        "outputDigest": digest,
        "logFile": log_name,
        "durationMs": int(dur_ms),
        "argv": argv,
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_archive_lane",
    }, separators=(",", ":")) + "\n")
    fh.flush(); os.fsync(fh.fileno())
PY

  if ((rc != 0)); then
    printf '[FAIL] %s (%s/%s) — see %s\n' "$LANE_ID" "$pillar" "$step_id" "$log_path" >&2
    return 0
  fi
  printf '[PASS] %s (%s/%s) %s (%dms)\n' "$LANE_ID" "$pillar" "$step_id" "$digest" "$dur_ms" >&2
}

visit_steps "${STEP_PLAN[@]}"

finished_ns="$(python3 -c 'import time; print(time.time_ns())')"
source_commit="git:$(git rev-parse HEAD 2>/dev/null || printf unknown00000000)"
source_tree="git-tree:$(git rev-parse 'HEAD^{tree}' 2>/dev/null || printf unknown00000000)"
sibling_digest="${FSS_DSR_SIBLING_CLOSURE_DIGEST:-$(python3 "$ROOT/scripts/sibling_closure.py" "$ROOT")}"
host_digest="sha256:$(python3 -c 'import hashlib, os, platform; print(hashlib.sha256("|".join([platform.node(), platform.platform(), platform.machine(), os.environ.get("FSS_DSR_HOST_ID", "")]).encode()).hexdigest())')"
target="${FSS_TARGET_TRIPLE:-$(uname -s)-$(uname -m)}"
manifest_root="$(python3 scripts/manifest_audit.py 2>/dev/null | sed -n 's/^effectiveRoot=//p' | head -1 || true)"
[[ -n "$manifest_root" ]] || manifest_root="unavailable"

receipt_path="$RECEIPT_DIR/archive-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-ARCHIVE-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
