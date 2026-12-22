#!/usr/bin/env bash
# TEST-AGENT-TAINT-001 (`fss-x4a.28.32`, GATE-115, wired into QL-AGENT-001):
# Unified direct-local proof family for:
#   1. prompt/control-text taint (FSS-175 memory non-authority + DOC-033 NL compiler taint)
#   2. capability projection before retrieval/count/rank (FSS-167 graph/search noninterference)
#   3. secret exclusion & redaction (FSS-179 protocol taint + scripts/secret_leak_scan.py)
#   4. confused-deputy attack refusals (FSS-175 + FSS-179 + DOC-033)
#
# Emits bounded 14-field JSONL logs plus a content-addressed, independently verified proof manifest.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
if [[ "${1:-}" == "--list" ]]; then
  printf '%s\n' \
    "fss_175_memory_non_authority_proof_contract" \
    "fss_167_capability_expansion" \
    "fss_179_protocol_taint_conformance" \
    "doc_033_nl_query_plan_compiler_contract" \
    "secret_leak_scan"
  exit 0
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_DIR="$ROOT/qualification-artifacts/test-agent-taint-001/run_${STAMP}"
mkdir -p "$RUN_DIR"

export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0
export RCH_ENABLED=false
export RCH_SHIM_LOCAL_IDE=1

TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]] && command -v rustup >/dev/null 2>&1; then
  CARGO=(rustup run "$TOOLCHAIN" cargo)
else
  CARGO=(cargo)
fi

STAGES_JSON="$RUN_DIR/stages.json"
echo "[]" > "$STAGES_JSON"

run_stage() {
  local stage_id="$1" pillar="$2" kind="$3"
  shift 3
  local log_path="$RUN_DIR/${stage_id}.log"
  local t0 t1 dur_ms
  echo "[test-agent-taint-001] Running stage: ${stage_id} (${pillar})"
  t0="$(python3 -c 'import time; print(time.time_ns())')"
  "$@" > "$log_path" 2>&1
  t1="$(python3 -c 'import time; print(time.time_ns())')"
  dur_ms=$(( (t1 - t0) / 1000000 ))
  python3 - "$STAGES_JSON" "$stage_id" "$pillar" "$kind" "$dur_ms" "$log_path" "$@" <<'PY'
import json, pathlib, sys
p = pathlib.Path(sys.argv[1])
rows = json.loads(p.read_text(encoding="utf-8"))
rows.append({
    "stageId": sys.argv[2],
    "pillar": sys.argv[3],
    "kind": sys.argv[4],
    "durationMs": int(sys.argv[5]),
    "logPath": sys.argv[6],
    "command": " ".join(sys.argv[7:]),
})
p.write_text(json.dumps(rows, indent=2), encoding="utf-8")
PY
}

cd "$ROOT"

echo "[test-agent-taint-001] Pre-check: manifest verifier + QL-AGENT-001 lane tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_agent_taint_001_manifest.py" -v
python3 -m unittest discover -s "$ROOT/tests" -p "test_ql_agent_lane.py" -v

run_stage "fss_175_memory_non_authority_proof_contract" "prompt_control_text_taint" "cargo_test" \
  "${CARGO[@]}" test --locked --offline -j 8 -p fss-search --test fss_175_memory_non_authority_proof_contract -- --nocapture

run_stage "fss_167_capability_expansion" "capability_projection_before_retrieval_count_rank" "cargo_test" \
  "${CARGO[@]}" test --locked --offline -j 8 -p fss-graph-algorithms --test fss_167_capability_expansion -- --nocapture

run_stage "fss_179_protocol_taint_conformance" "secret_exclusion_and_redaction" "cargo_test" \
  "${CARGO[@]}" test --locked --offline -j 8 -p fss-cli --test fss_179_protocol_taint_conformance -- --nocapture

run_stage "doc_033_nl_query_plan_compiler_contract" "confused_deputy_refusal" "cargo_test" \
  "${CARGO[@]}" test --locked --offline -j 8 -p fss-cli --test doc_033_nl_query_plan_compiler_contract -- --nocapture

run_stage "secret_leak_scan" "secret_exclusion_and_redaction" "policy_check" \
  python3 "$ROOT/scripts/secret_leak_scan.py" --path "$RUN_DIR"

python3 "$ROOT/scripts/test_agent_taint_001_manifest.py" build \
  --repo-root "$ROOT" \
  --run-dir "$RUN_DIR" \
  --stages-json "$STAGES_JSON" \
  --stamp "$STAMP"

python3 "$ROOT/scripts/test_agent_taint_001_manifest.py" verify \
  --manifest "$RUN_DIR/manifest.json"

SUMMARY_PATH="$ROOT/qualification-artifacts/test-agent-taint-001/summary_${STAMP}.json"
cp "$RUN_DIR/manifest.json" "$SUMMARY_PATH"
echo "[test-agent-taint-001] PASS: verified manifest -> $SUMMARY_PATH"
