#!/usr/bin/env bash
# FSS-207 (`fss-x4a.24.7`) E2E Qualification Script:
# NOW/CHANGED/WHY/UNKNOWN/AT-RISK/NEXT SituationFrame grammar plus obligation, resource,
# affordance, context, and compression capsule sections.
#
# Usage:
#   scripts/e2e/fss_207_situation_frame_grammar.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-207"
RUN_LOG_DIR="${OUT_DIR}/run_${RUN_ID}"
mkdir -p "${RUN_LOG_DIR}"

export RCH_ENABLED=false
export FSS_TEST_LOG_DIR="${RUN_LOG_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"

echo "[fss-207] Stage 1/3: Clippy -D warnings on FSS-207 frame grammar and invariants suites"
cargo clippy --locked --offline -j 8 -p fss-reference \
  --test fss_207_211_frame_grammar_compression_contract -- -D warnings

echo "[fss-207] Stage 2/3: Run FSS-207 SituationFrame grammar, capsule sections & invariants tests"
cargo test --locked --offline -j 8 -p fss-reference \
  --test fss_207_211_frame_grammar_compression_contract \
  --test situation_invariants_contract -- --nocapture

echo "[fss-207] Stage 3/3: Validate 14-field JSONL log and emit summary receipt"
SUMMARY_FILE="${OUT_DIR}/summary_${RUN_ID}.json"

python3 - "${RUN_LOG_DIR}" "${SUMMARY_FILE}" "${RUN_ID}" <<'PY'
import json
import sys
from pathlib import Path

log_dir = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
run_id = sys.argv[3]

required = [
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
]

records = []
for path in sorted(log_dir.glob("*.jsonl")):
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        obj = json.loads(raw)
        missing = [k for k in required if k not in obj]
        if missing:
            raise SystemExit(f"{path}:{idx} missing fields: {missing}")
        if obj["outcome"] != "ok":
            raise SystemExit(f"{path}:{idx} non-ok outcome: {obj['outcome']}")
        if obj["bead_id"] == "fss-x4a.24.7":
            records.append(obj)

if len(records) < 1:
    raise SystemExit(f"expected >= 1 FSS-207 JSONL record, got {len(records)}")

summary = {
    "bead_id": "FSS-207",
    "bead_ref": "fss-x4a.24.7",
    "run_id": run_id,
    "status": "pass",
    "records_validated": len(records),
    "repro_command": "bash scripts/e2e/fss_207_situation_frame_grammar.sh --working-tree",
    "tests": [r["test_name"] for r in records],
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[fss-207] PASS: {len(records)} 14-field JSONL records validated; summary -> {summary_path}")
PY
