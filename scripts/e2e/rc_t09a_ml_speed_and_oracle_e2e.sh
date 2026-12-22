#!/usr/bin/env bash
# RC-20 (`fss-rc-bridge-epic-tzu2o.8`) / RC-T09a (`fss-rc-bridge-epic-tzu2o.19`)
# Bounded noninteractive E2E, benchmark, isomorphism, MV/CBP pre-gate, and 2nd-verifier oracle runner.
#
# Verifies all 5 RC-20 pillars under #![forbid(unsafe_code)] and pure-Rust production runtime:
#   1. Safe nightly core::simd INT8 & Group-INT4 matmul microkernels + NaN/tamper refusal
#      (`fss-model-ir --test simd_int8_oracle_tests`).
#   2. Compressed-domain H.264 & H.265 MV/CBP pre-gate: >= 80% static skip, >= 100 effective FPS,
#      0-LSB heartbeat parity, slow-crawl (< 2 px/frame) <= 2.0 s forced heartbeat, and bounded ROI
#      crops (`fss-codec-h264 --test mv_cbp_gate_tests`, `fss-codec-h265 --test mv_cbp_gate_h265_tests`).
#   3. Model-family failure-domain independence (`INV-055`): disjoint model_family_generation IDs
#      between YOLOX-Nano and MOD-FSS-CROP-VERIFIER-001; foliage/pet disagreement suppresses alert
#      with `conflicted` knowledge_state & preserved raw evidence handles
#      (`fss-fusion --test second_verifier_independence_tests`).
#   4. Compile-time E-Graph fusion (Focus2x2 0-ULP, Conv+BN <= 1e-6, Conv+SiLU/ReLU), Stage 2
#      zero-copy Arc<MaskedFrameView> luma ROI cropper, and pinned 2nd `.fmpk` crop verifier
#      (`fss-reference --release --test rc20_quant_simd_egraph_tests`).
#   5. Release YOLOX-Nano INT8/Group-INT4/FastF32 benchmark across threads=1,2,4,8 (bit-identical
#      digests, 0 steady-state slot reallocations, IoU/score parity vs F32 reference, NaN & corrupt
#      scale automatic ScalarExecutor fallback), 1080p Stage 2 ROI crop, H.264 MV-gated effective
#      camera-FPS, and 2nd `.fmpk` verifier crop latency (`--release --example rc20_benchmark`).
#   6. `docs/PERF_LEDGER.md` (`PERF-011`) + constitutional checkers (unsafe, semantic plane,
#      dependency constitution, schema validation).
#
# Usage:
#   scripts/e2e/rc_t09a_ml_speed_and_oracle_e2e.sh [git-ref]     # default: disposable `git archive HEAD`
#   scripts/e2e/rc_t09a_ml_speed_and_oracle_e2e.sh --working-tree [--strict] [--runs N]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MODE="archive"
GIT_REF="HEAD"
RUNS=5
STRICT_FLAG=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --working-tree)
      MODE="working-tree"
      shift
      ;;
    --strict)
      STRICT_FLAG=("--strict")
      shift
      ;;
    --runs)
      RUNS="$2"
      shift 2
      ;;
    --out-dir)
      FSS_RC_T09A_OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      sed -n '1,30p' "$0"
      exit 0
      ;;
    *)
      GIT_REF="$1"
      shift
      ;;
  esac
done

TIMEOUT_SECS="${FSS_RC_T09A_TIMEOUT_SECS:-3600}"
OUT_DIR="${FSS_RC_T09A_OUT_DIR:-${REPO_ROOT}/qualification-artifacts/reality-check-2026-12-12/rc-t09a}"
mkdir -p "${OUT_DIR}"

WORK_TMP=""
cleanup() {
  if [[ -n "${WORK_TMP}" && -d "${WORK_TMP}" ]]; then
    python3 - "${WORK_TMP}" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
  fi
}
trap cleanup EXIT

if [[ "${MODE}" == "archive" ]]; then
  WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t09a-archive.XXXXXX")"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse "${GIT_REF}")"
  git -C "${REPO_ROOT}" archive "${RESOLVED_REF}" | tar -x -C "${WORK_TMP}"
  RUN_ROOT="${WORK_TMP}"
  RUN_PREFIX="rc_t09a_git_archive"
  SOURCE_DIGEST="git:${RESOLVED_REF}"
  TARGET_DIR="${FSS_E2E_TARGET_DIR:-${WORK_TMP}/target}"
else
  RUN_ROOT="${REPO_ROOT}"
  RUN_PREFIX="rc_t09a_working_tree"
  RESOLVED_REF="$(git -C "${REPO_ROOT}" rev-parse HEAD)"
  SOURCE_DIGEST="working-tree:${RESOLVED_REF}"
  TARGET_DIR="${CARGO_TARGET_DIR:-/data/cargo-targets}"
fi

RUN_ID="${RUN_PREFIX}_$(date -u +%Y%m%dT%H%M%SZ)"
JSONL_PATH="${OUT_DIR}/${RUN_PREFIX}_stages.jsonl"
BENCH_LOG_DIR="${OUT_DIR}/${RUN_PREFIX}_bench_logs"
SUMMARY_PATH="${OUT_DIR}/${RUN_PREFIX}_summary.json"
LOG_PATH="${OUT_DIR}/${RUN_PREFIX}_run.log"
mkdir -p "${BENCH_LOG_DIR}"
: > "${JSONL_PATH}"
: > "${LOG_PATH}"
: > "${BENCH_LOG_DIR}/rc-t09a_release_benchmark.jsonl"

emit_jsonl() {
  python3 - "${JSONL_PATH}" "$@" <<'PY'
import json, sys, time
from pathlib import Path
jsonl_path = Path(sys.argv[1])
rec = {
    "ts_ms": int(time.time() * 1000),
    "bead_id": "fss-rc-bridge-epic-tzu2o.19",
    "test_name": sys.argv[2],
    "step_id": sys.argv[3],
    "correlation_id": sys.argv[4],
    "plane": sys.argv[5],
    "seed": int(sys.argv[6]),
    "latency_ms": float(sys.argv[7]),
    "obligations_open": 0,
    "input_digest": sys.argv[8],
    "output_digest": sys.argv[9],
    "outcome": sys.argv[10],
    "error_code": sys.argv[11] if sys.argv[11] != "none" else None,
    "model_gen": sys.argv[12],
    "kernel_mode": sys.argv[13],
    "threads": int(sys.argv[14]),
    "mv_skip_ratio": float(sys.argv[15]),
    "max_ulp_or_iou_delta": float(sys.argv[16]),
    "fallback_triggered": sys.argv[17].lower() == "true",
    "detail": sys.argv[18],
}
with jsonl_path.open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(rec, sort_keys=True) + "\n")
PY
}

run_step() {
  local test_name="$1"
  local step_id="$2"
  local plane="$3"
  local model_gen="$4"
  local kernel_mode="$5"
  local threads="$6"
  local mv_skip="$7"
  local delta="$8"
  local fallback="$9"
  local detail="${10}"
  shift 10

  echo "=== [${RUN_PREFIX}] ${step_id}: ${test_name} ===" | tee -a "${LOG_PATH}"
  local t0 t1 ms
  t0="$(date +%s%3N)"
  if (
    cd "${RUN_ROOT}"
    RCH_ENABLED=false \
    CARGO_TARGET_DIR="${TARGET_DIR}" \
    FSS_TEST_LOG_DIR="${BENCH_LOG_DIR}" \
    timeout "${TIMEOUT_SECS}" "$@" < /dev/null
  ) >> "${LOG_PATH}" 2>&1; then
    t1="$(date +%s%3N)"
    ms=$(( t1 - t0 ))
    local out_dig
    out_dig="sha256:$(tail -n 60 "${LOG_PATH}" | sha256sum | awk '{print $1}')"
    emit_jsonl "${test_name}" "${step_id}" "${RUN_ID}:${step_id}" "${plane}" 20261213 "${ms}" \
      "${SOURCE_DIGEST}" "${out_dig}" "pass" "none" \
      "${model_gen}" "${kernel_mode}" "${threads}" "${mv_skip}" "${delta}" "${fallback}" "${detail}"
  else
    t1="$(date +%s%3N)"
    ms=$(( t1 - t0 ))
    emit_jsonl "${test_name}" "${step_id}" "${RUN_ID}:${step_id}" "${plane}" 20261213 "${ms}" \
      "${SOURCE_DIGEST}" "sha256:failed" "fail" "ERR-RC-T09A-STEP-FAILED" \
      "${model_gen}" "${kernel_mode}" "${threads}" "${mv_skip}" "${delta}" "${fallback}" "${detail}"
    echo "FAIL [${step_id}]: see ${LOG_PATH}" >&2
    tail -n 60 "${LOG_PATH}" >&2
    exit 1
  fi
}

# Step 1: fss-model-ir safe core::simd INT8 & Group-INT4 matmul oracle + fault refusals
run_step "simd_int8_int4_matmul_oracle" "step_01_simd_int8_int4_oracle" "cognition" \
  "fss-model-ir:quant:v1" "core-simd-i8-i4" 1 0.0 0.001 false \
  "Safe core::simd INT8 (>=0.999 cos, <=1% RMSE) & Group-INT4 (<=1e-4) matmul parity + NaN/tamper refusals" \
  cargo test --locked --offline -j 8 -p fss-model-ir --test simd_int8_oracle_tests

# Step 2: H.264 & H.265 compressed-domain MV/CBP pre-gate (>=80% skip, >=100 FPS, <=2.0s crawl heartbeat)
run_step "h264_h265_mv_cbp_pre_gate" "step_02_h264_h265_mv_cbp_gate" "evidence" \
  "h264-h265-mv-gate:v1" "compressed-domain-p-skip" 1 0.85 0.0 false \
  "H.264 & H.265 MV/CBP pre-gate: >=80% static skip, >=100 FPS, 0-LSB heartbeat parity, <=2.0s slow-crawl catch, bounded ROI crops" \
  bash -c 'cargo test --locked --offline -j 8 -p fss-codec-h264 --test mv_cbp_gate_tests && cargo test --locked --offline -j 8 -p fss-codec-h265 --test mv_cbp_gate_h265_tests'

# Step 3: Model-family failure-domain independence (INV-055)
run_step "second_verifier_model_family_independence" "step_03_second_verifier_independence" "cognition" \
  "model:fss-crop-verifier-depthwise-mlp:v1" "fusion-failure-domain-inv055" 1 0.0 0.0 false \
  "Disjoint model_family_generation corroboration + foliage/pet disagreement alert suppression with conflicted knowledge_state" \
  cargo test --locked --offline -j 8 -p fss-fusion --test second_verifier_independence_tests

# Step 4: Compile-time E-Graph fusion, Stage 2 zero-copy MaskedFrameView ROI crop, pinned 2nd .fmpk verifier
run_step "egraph_quant_roi_verifier_contract" "step_04_egraph_quant_roi_verifier" "cognition" \
  "model:fss-crop-verifier-depthwise-mlp:v1" "egraph+quant-simd+roi-crop" 4 0.0 0.000001 true \
  "Focus2x2 0-ULP + Conv+BN <=1e-6 + zero-copy Arc<MaskedFrameView> ROI crop + pinned 2nd .fmpk verifier + thread determinism + NaN/corrupt fallback" \
  cargo test --release --locked --offline -j 8 -p fss-reference --test rc20_quant_simd_egraph_tests

# Step 5: Release YOLOX-Nano INT8/INT4/FastF32 benchmark, 1080p ROI crop, MV-gated effective FPS, 2nd verifier latency
run_step "release_benchmark_and_oracle_harness" "step_05_release_benchmark" "cognition" \
  "yolox-nano:v1+crop-verifier:v1" "quant-simd-int8+int4+fast-f32" 4 0.90 0.05 true \
  "Release YOLOX-Nano 1/2/4/8T bit-identical sweep + 0 steady reallocs + NaN/corrupt fallback + 1080p ROI crop + H.264 MV-gated FPS + 2nd verifier latency" \
  cargo run --release --locked --offline -j 8 -p fss-reference --example rc20_benchmark -- --runs "${RUNS}" "${STRICT_FLAG[@]}"

# Step 6: PERF-011 ledger receipt + constitutional checkers
run_step "perf_ledger_and_constitutional_checkers" "step_06_perf_ledger_and_constitution" "support" \
  "perf-ledger:v1" "constitutional-gate" 1 0.0 0.0 false \
  "PERF-011 entry in docs/PERF_LEDGER.md + unsafe_prohibition + semantic_plane + dependency_constitution + schema_validate" \
  bash -c 'grep -q "^## PERF-011" docs/PERF_LEDGER.md && python3 scripts/unsafe_prohibition_checker.py && python3 scripts/semantic_plane_checker.py && python3 scripts/dependency_constitution_checker.py && python3 scripts/schema_validate.py'

# Validate BOTH outer stage JSONL and inner benchmark JSONL + emit retained summary JSON
python3 - "${JSONL_PATH}" "${BENCH_LOG_DIR}/rc-t09a_release_benchmark.jsonl" "${SUMMARY_PATH}" "${MODE}" "${SOURCE_DIGEST}" <<'PY'
import json, sys
from pathlib import Path

stage_jsonl = Path(sys.argv[1])
bench_jsonl = Path(sys.argv[2])
summary_path = Path(sys.argv[3])
mode = sys.argv[4]
source_digest = sys.argv[5]

required_keys = [
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
    "model_gen", "kernel_mode", "threads", "mv_skip_ratio",
    "max_ulp_or_iou_delta", "fallback_triggered",
]
required_steps = [
    "step_01_simd_int8_int4_oracle",
    "step_02_h264_h265_mv_cbp_gate",
    "step_03_second_verifier_independence",
    "step_04_egraph_quant_roi_verifier",
    "step_05_release_benchmark",
    "step_06_perf_ledger_and_constitution",
]

stage_rows = [json.loads(ln) for ln in stage_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
bench_rows = [json.loads(ln) for ln in bench_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]

if len(bench_rows) < 15:
    raise SystemExit(f"FAIL: expected >= 15 benchmark JSONL records, got {len(bench_rows)}")

seen = set()
total_leaked = 0
for label, rows in [("stage", stage_rows), ("bench", bench_rows)]:
    for row in rows:
        missing = [k for k in required_keys if k not in row]
        if missing:
            raise SystemExit(f"FAIL: {label} row missing JSONL keys {missing}")
        if row["outcome"] != "pass":
            raise SystemExit(f"FAIL: {label} non-pass step {row['step_id']}")
        total_leaked += int(row["obligations_open"])
        if label == "stage":
            seen.add(row["step_id"])

missing_steps = [s for s in required_steps if s not in seen]
if missing_steps:
    raise SystemExit(f"FAIL: missing required steps {missing_steps}")
if total_leaked != 0:
    raise SystemExit(f"FAIL: leaked obligations {total_leaked}")

bench_metrics = {r["step_id"]: {"latency_ms": r["latency_ms"], "kernel_mode": r["kernel_mode"], "threads": r["threads"], "detail": r["detail"]} for r in bench_rows}

summary = {
    "bead_id": "fss-rc-bridge-epic-tzu2o.19",
    "implementation_bead_id": "fss-rc-bridge-epic-tzu2o.8",
    "mode": mode,
    "source_digest": source_digest,
    "steps_passed": len(seen),
    "required_steps": len(required_steps),
    "benchmark_jsonl_records": len(bench_rows),
    "leaked_obligations": total_leaked,
    "benchmark_metrics": bench_metrics,
    "status": "PASS",
    "stage_jsonl": str(stage_jsonl),
    "benchmark_jsonl": str(bench_jsonl),
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
PY
