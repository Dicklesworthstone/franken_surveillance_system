#!/usr/bin/env bash
# QL-THREAT-001 — Reusable local qualification lane: threat & corroboration (`fss-x4a.29.9`).
#
# Exact scope (`architecture/release_qualification.json`, `docs/LOCAL_QUALIFICATION_WITH_DSR.md`):
#   1. calibration_and_alert_budget     — split conformal calibration, e-process Ville bounds, fusion schemas
#   2. independence_and_failure_domains — d-separation shared-failure-domain audit & common-cause clustering
#   3. hard_negative_and_miss_ledger    — calibration invalidation, cascade recovery, fixed-threshold holdout errors
#   4. sensor_health_and_tamper         — sticky optical tamper/occlusion detection & degraded coverage screening
#   5. multi_source_corroboration       — multi-camera, geometry, stream, and historical health corroboration CLI
#
# Never contacts external providers or networks (`CARGO_NET_OFFLINE=true`).
# Never upgrades a skipped, unavailable, or failed check into a pass.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-THREAT-001"
LANE_NAME="threat"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/threat.sh [--list] [--receipt-dir DIR]
                               [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                               [--only-static] [--dry-run-missing-prereq]
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_THREAT_RECEIPT_DIR:-}"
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
    *) printf 'QL-THREAT-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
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


# Keep command words intact, including the boundaries between Cargo invocations.
# --list, the executor and the verifier all consume this same ordered list.
STEP_PLAN=()
declare_step() { STEP_PLAN+=("$#" "$@"); }

# Static threat schema and registry consistency checks.
declare_step "thr-01-threat-schema-constitution" "calibration_and_alert_budget" python3 scripts/schema_validate.py
declare_step "thr-02-threat-registry-consistency" "calibration_and_alert_budget" python3 scripts/architecture_registry_consistency.py

# Includes GATE-080 perception quality, staged-threat recall, benign-exposure false-alert SLOs,
# and TEST-MODEL-QUALITY-001 proof family alongside conformal/e-process fusion contracts.
declare_step "thr-03-conformal-eprocess-and-fusion" "calibration_and_alert_budget" \
  run_multi_cargo \
    test --locked -p fss-fusion --lib \
      --test fusion_contract \
      --test ablation_contract \
    :: \
    test --locked -p fss-qual-sim \
      --test slo_quality_001_qualification_contract \
      --test slo_recall_001_qualification_contract \
      --test slo_false_alert_001_qualification_contract \
      --test test_model_quality_001_proof_family
declare_step "thr-04-shared-failure-domain-dsep" "independence_and_failure_domains" \
  "${CARGO_CMD[@]}" test --locked -p fss-graph-algorithms \
    --test fss_161_d_separation_failure_domains_contract
# Retain the public FSS-100 scoring fixture for independent checks of the error identities.
declare_step "thr-05-calibration-invalidation-and-cascade" "hard_negative_and_miss_ledger" \
  run_multi_cargo \
    test --locked -p fss-reference \
      --test corroboration_dependencies_contract \
      --test calibration_invalidation_contract \
      --test calibration_invalidation_coverage_contract \
      --test detector_cascade_contract \
      --test detector_cascade_recovery_contract \
    :: \
    test --locked -p fss-cli --test evaluation_cli -- --show-output
# Includes SLO-ALERT-001 alert delivery latency & containment qualification contract.
declare_step "thr-05b-slo-alert-qualification" "hard_negative_and_miss_ledger" \
  "${CARGO_CMD[@]}" test --locked -p fss-qual-sim \
    --test slo_alert_001_qualification_contract
declare_step "thr-06-sensor-tamper-and-health-coverage" "sensor_health_and_tamper" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test sensor_tamper_stickiness_contract
declare_step "thr-07-corroboration-and-health-cli-e2e" "multi_source_corroboration" \
  "${CARGO_CMD[@]}" test --locked -p fss-cli \
    --test corroborate_cli_contract \
    --test corroborate_fusion_cli_contract \
    --test corroborate_stream_cli \
    --test corroborate_stream_detector_cli \
    --test corroborate_stream_geometry_cli \
    --test historical_health_corroboration_cli \
    --test recorded_health_cli_contract \
    --test watch_stream_health_cli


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
# Run multiple `cargo` invocations separated by `::` under one receipt step, failing closed on the
# first non-zero exit (explicit `|| return $?` because `run_step` invokes commands under `set +e`).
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
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-threat")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/threat-steps.jsonl"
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
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_threat_corroboration",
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

receipt_path="$RECEIPT_DIR/threat-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-THREAT-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
