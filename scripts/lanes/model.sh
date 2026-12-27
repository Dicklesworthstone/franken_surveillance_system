#!/usr/bin/env bash
# QL-MODEL-001 — Reusable local qualification lane: model for model+hardware (`fss-x4a.29.7`).
#
# Exact scope (`architecture/release_qualification.json`, `architecture/local_qualification.toml`):
#   1. artifact_identity_and_schema       — schema/plane constitution, foreign-model-runtime absence, IR/manifest/quant/accel/decision-cards
#   2. operator_coverage_and_differential — frozen ONNX/detector operators, SIMD/scalar parity & PyTorch/ONNX lab-oracle differential harness
#   3. deterministic_receipt_and_cli      — reference scalar/packed/fused/dispatch/thermal/receipt/pool & real YOLOX-Nano CLI/cascade contracts
#   4. oom_cancel_and_resource_envelopes  — MODEL-INV-008 8-axis hard envelopes, TEST-MODEL-HOST-001 OOM/hang/crash/privacy, quotas & quiescence
#   5. quality_perception_and_shadow_gates — WP-090 perception cascade, activity sentinel, calibrated fusion/ablation & SLO-DETECT/QUALITY
#
# No weights are downloaded (`CARGO_NET_OFFLINE=true`): suites pin behavior against retained
# fixtures and registered identities only. Never upgrades skipped, unavailable, or failed checks.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LANE_ID="QL-MODEL-001"
LANE_NAME="model"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/lanes/model.sh [--list] [--receipt-dir DIR]
                              [--verify-receipt RECEIPT_JSON [--allow-static-only]]
                              [--only-static] [--dry-run-missing-prereq]
USAGE
}

MODE="run"
RECEIPT_DIR="${FSS_MODEL_RECEIPT_DIR:-${FSS_MODEL_BUNDLE_DIR:-}}"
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
    *) printf 'QL-MODEL-001: unknown argument: %s\n' "$1" >&2; usage; exit 4 ;;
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

# 8 ordered steps spanning all 5 registered QL-MODEL-001 pillars (2 static + 6 compiled Rust/CLI steps).
declare_step "mod-01-schema-constitution" "artifact_identity_and_schema" python3 scripts/schema_validate.py
declare_step "mod-02-semantic-plane-isolation" "artifact_identity_and_schema" python3 scripts/semantic_plane_checker.py

declare_step "mod-03-artifact-identity-and-absence" "artifact_identity_and_schema" \
  run_model_identity_and_absence \
    --test fss_148_model_decision_cards_contract \
    --test memory_plan_contract \
    --test model_accelerator_contract \
    --test model_invariants_contract \
    --test model_ir_contract \
    --test model_ir_v2_contract \
    --test model_lifecycle_contract \
    --test model_quantization_contract \
    --test model_runtime_contracts_suite \
    --test model_scheduler_contract \
    --test onnx_artifact_export \
    --test simd_int8_oracle_tests

declare_step "mod-04-operator-coverage-and-differential" "operator_coverage_and_differential" \
  "${CARGO_CMD[@]}" test --locked -p fss-model-ir \
    --test model_differential_harness_contract \
    --test onnx_attention_execution \
    --test onnx_batch_normalization_execution \
    --test onnx_broadcast_execution \
    --test onnx_clip_execution \
    --test onnx_conv_transpose_execution \
    --test onnx_detector_blocks_execution \
    --test onnx_dfl_execution \
    --test onnx_gemm_execution \
    --test onnx_hard_sigmoid_execution \
    --test onnx_leaky_relu_execution \
    --test onnx_normalization_execution \
    --test onnx_pad_execution \
    --test onnx_padding_execution \
    --test onnx_pooling_execution \
    --test onnx_preprocess_execution \
    --test onnx_resize_execution \
    --test onnx_shape_program_execution \
    --test onnx_structure_execution \
    --test resize_coordinates_standalone \
    --test resize_linear_coordinates_standalone \
    --test unary_math_execution

declare_step "mod-05-reference-executors-and-receipts" "deterministic_receipt_and_cli" \
  "${CARGO_CMD[@]}" test --locked -p fss-reference \
    --test fss_139_scalar_detector_executor_contract \
    --test fss_140_scratch_planner_contract \
    --test fss_141_kernel_dispatch_receipts_contract \
    --test fss_142_packed_tiled_matrix_kernels_contract \
    --test fss_143_preprocess_postprocess_fusion_contract \
    --test fss_150_thermal_pressure_scheduler_contract \
    --test model_invariants_proof_contract \
    --test model_pool_contract \
    --test model_receipt_contract \
    --test test_model_host_001_proof_family

declare_step "mod-06-model-cli-and-cascade" "deterministic_receipt_and_cli" \
  "${CARGO_CMD[@]}" test --locked -p fss-cli \
    --test inference_cli_contract \
    --test detector_cascade_cli_contract \
    --test watch_stream_detector_cli \
    --test slo_model_001_package_detect_contract

declare_step "mod-07-oom-cancel-and-resource-envelopes" "oom_cancel_and_resource_envelopes" \
  run_multi_cargo \
    test --locked -p fss-tensor \
      --test buffer_accounting_contract \
      --test canonical_tensor_family \
      --test doc_039_mechanical_sympathy_contract \
      --test doc_054_pyramid_tile_accel_contract \
      --test frame_pool_contract \
      --test model_inv_008_hard_resource_envelopes \
      --test source_to_tensor_lineage_contract \
      --test tensor_core_contract \
      --test test_model_host_001_proof_family \
    :: \
    test --locked -p fss-model-ir \
      --test invocation_property_family \
      --test quotas_family \
    :: \
    test --locked -p fss-qual-sim \
      --test slo_quiescence_001_qualification_contract \
      --test slo_model_001_qualification_contract

declare_step "mod-08-quality-perception-and-shadow" "quality_perception_and_shadow_gates" \
  run_multi_cargo \
    test --locked -p fss-model-ir \
      --test fss_076_detector_segmenter_candidate \
      --test fss_077_tracker_candidate \
      --test fss_079_open_vocab_verifier \
      --test fss_080_perception_eval_harness \
      --test openset_novelty_001 \
    :: \
    test --locked -p fss-twin \
      --test fss_078_activity_sentinel_gate \
    :: \
    test --locked -p fss-fusion \
      --test ablation_contract \
      --test fusion_contract \
    :: \
    test --locked -p fss-qual-sim \
      --test slo_detect_001_qualification_contract \
      --test slo_quality_001_qualification_contract \
      --test test_model_quality_001_proof_family \
    :: \
    test --locked -p fss-reference --lib -- ingest::package_detect::review::tests:: \
    :: \
    test --locked -p fss-cli --bin fss -- legacy_bins::fss_infer::package_cli::immutable::tests:: \
    :: \
    test --locked -p fss-cli \
      --test rc_t88_second_model_cascade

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

run_model_identity_and_absence() {
  python3 "$ROOT/scripts/foreign_model_runtime_absence.py" || return $?
  "${CARGO_CMD[@]}" test --locked -p fss-model-ir "$@"
}

started_ns="$(python3 -c 'import time; print(time.time_ns())')"
if [[ -z "$RECEIPT_DIR" ]]; then
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --unique "$ROOT/qualification-artifacts/local/${stamp}-model")"
else
  RECEIPT_DIR="$(python3 "$ROOT/scripts/qualification_receipt.py" prepare-run-dir --exact "$RECEIPT_DIR")"
fi

records="$RECEIPT_DIR/commands.jsonl"
steps_log="$RECEIPT_DIR/model-steps.jsonl"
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
        "guidance": "none" if status == "passed" else "inspect_step_log_and_repair_model_lane",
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

receipt_path="$RECEIPT_DIR/model-receipt.json"
receipt_status="$(python3 "$ROOT/scripts/qualification_receipt.py" finalize \
  --output "$receipt_path" --records "$records" --lane "$LANE_NAME" \
  --source-commit "$source_commit" --source-tree "$source_tree" \
  --sibling-digest "$sibling_digest" --host-digest "$host_digest" \
  --toolchain "${TOOLCHAIN:-unavailable}" --target "$target" \
  --started-ns "$started_ns" --finished-ns "$finished_ns" \
  --status "$overall_status" --manifest-root "$manifest_root" \
  --cargo-lock "$ROOT/Cargo.lock")"

printf 'QL-MODEL-001 receipt: %s (status=%s)\n' "$receipt_path" "$receipt_status" >&2
[[ "$receipt_status" == "passed" ]]
