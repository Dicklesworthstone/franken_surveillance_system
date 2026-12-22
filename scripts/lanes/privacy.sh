#!/usr/bin/env bash
# QL-PRIVACY-001 — Reusable local qualification lane: privacy for deployment profile (`fss-x4a.29.11`).
#
# Exact scope (`architecture/release_qualification.json`, `architecture/local_qualification.toml`):
#   1. mask_before_egress          — FSS-092 reprojection, CLI privacy mask, payment-zone & audio hard-off
#   2. retention_and_data_classes  — schema/data-class constitution & minimization checks
#   3. export_and_consent          — FLDT Ed25519 rights-verdict leases & raw export privacy contracts
#   4. deletion_closure_and_slo    — graph-complete deletion closure, holds, audit roles & SLO-DELETE-001
#   5. capability_noninterference  — pre-expansion graph/memory/protocol capability & taint noninterference
#
# Never contacts external providers or networks (`CARGO_NET_OFFLINE=true`).
# Never upgrades a skipped, unavailable, or failed check into a pass.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-PRIVACY-001"
LANE_NAME="privacy"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/privacy.sh [--list] [--receipt-dir DIR]
                                [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                                [--only-static] [--dry-run-missing-prereq]
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_PRIVACY_RECEIPT_DIR:-${FSS_PRIVACY_BUNDLE_DIR:-}}"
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
    *) printf 'QL-PRIVACY-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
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

# 8 ordered steps spanning all 5 registered QL-PRIVACY-001 pillars (2 static + 6 Rust contract steps).
declare_step "prv-01-schema-constitution" "retention_and_data_classes" python3 scripts/schema_validate.py
declare_step "prv-02-semantic-plane-isolation" "capability_noninterference" python3 scripts/semantic_plane_checker.py

declare_step "prv-03-mask-before-egress-and-reprojection" "mask_before_egress" \
  run_multi_cargo \
    test --locked -p fss-reference \
      --test fss_092_privacy_mask_reprojection_contract \
      --test privacy_mask_reprojection_contract \
      --test vit_011_payment_zone_contract \
    :: \
    test --locked -p fss-cli \
      --test privacy_mask_cli_contract \
      --test vit_011_payment_zone_e2e_contract

declare_step "prv-04-audio-hard-off-and-minimization" "mask_before_egress" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test fss_041_uvc_audio_disabled_zero_artifacts \
    --test audio_anomaly_gate_contract

declare_step "prv-05-rights-lease-and-raw-export" "export_and_consent" \
  run_multi_cargo \
    test --locked -p fss-reference \
      --test vit_010_rights_lease_contract \
    :: \
    test --locked -p fss-cli \
      --test vit_010_rights_lease_e2e_contract \
      --test raw_export_privacy_cli_contract

declare_step "prv-06-deletion-closure-and-holds" "deletion_closure_and_slo" \
  run_multi_cargo \
    test --locked -p fss-reference \
      --test deletion_audit_role_contract \
      --test deletion_batches_contract \
      --test deletion_belief_admission_contract \
      --test deletion_belief_contract \
      --test deletion_effect_lifecycle_contract \
      --test deletion_index_proof_contract \
      --test source_deletion_closure_contract \
    :: \
    test --locked -p fss-cli \
      --test deletion_scope_cli_contract

declare_step "prv-07-deletion-slo-qualification" "deletion_closure_and_slo" \
  "${CARGO_CMD[@]}" test --locked -p fss-qual-sim \
    --test slo_delete_001_qualification_contract

declare_step "prv-08-capability-noninterference-and-taint" "capability_noninterference" \
  run_multi_cargo \
    test --locked -p fss-graph-algorithms \
      --test fss_167_capability_expansion \
    :: \
    test --locked -p fss-search \
      --test fss_175_memory_non_authority_proof_contract \
    :: \
    test --locked -p fss-cli \
      --test fss_179_protocol_taint_conformance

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
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-privacy")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/privacy-steps.jsonl"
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
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_privacy_lane",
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

receipt_path="$RECEIPT_DIR/privacy-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-PRIVACY-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
