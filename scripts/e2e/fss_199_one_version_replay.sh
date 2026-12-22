#!/usr/bin/env bash
# FSS-199 (`fss-x4a.26.19`) E2E Qualification Script:
# Integrated one-version `media -> model -> graph -> event -> ATP` replay scenario
# (`crates/fss-reference/src/one_version_replay.rs`).
#
# Usage:
#   scripts/e2e/fss_199_one_version_replay.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-199"
mkdir -p "${OUT_DIR}"

export RCH_ENABLED=false
export FSS_TEST_LOG_DIR="${OUT_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"

echo "[fss-199] Stage 1/3: Clippy -D warnings on fss-reference one_version_replay contract"
cargo clippy --locked --offline -j 8 -p fss-reference \
  --test fss_199_one_version_replay_contract -- -D warnings

echo "[fss-199] Stage 2/3: Run FSS-199 integrated media->model->graph->event->ATP replay suite"
cargo test --locked --offline -j 8 -p fss-reference \
  --test fss_199_one_version_replay_contract -- --nocapture

echo "[fss-199] Stage 3/3: Validate 14-field structured JSONL logs and emit summary receipt"
JSONL_FILE="${OUT_DIR}/fss_199_${RUN_ID}.jsonl"
SUMMARY_FILE="${OUT_DIR}/summary_${RUN_ID}.json"

python3 - "${JSONL_FILE}" "${SUMMARY_FILE}" "${RUN_ID}" <<'PY'
import json
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
run_id = sys.argv[3]

required = [
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
]

if not jsonl_path.exists():
    raise SystemExit(f"missing JSONL log: {jsonl_path}")

records = []
for idx, raw in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), 1):
    if not raw.strip():
        continue
    obj = json.loads(raw)
    missing = [k for k in required if k not in obj]
    if missing:
        raise SystemExit(f"line {idx} missing fields: {missing}")
    if obj["bead_id"] != "FSS-199":
        raise SystemExit(f"line {idx} unexpected bead_id: {obj['bead_id']}")
    if obj["outcome"] != "pass":
        raise SystemExit(f"line {idx} non-pass outcome: {obj['outcome']}")
    records.append(obj)

if len(records) < 3:
    raise SystemExit(f"expected >= 3 JSONL records, got {len(records)}")

summary = {
    "bead_id": "FSS-199",
    "bead_ref": "fss-x4a.26.19",
    "run_id": run_id,
    "status": "pass",
    "records_validated": len(records),
    "jsonl_log": str(jsonl_path),
    "repro_command": "bash scripts/e2e/fss_199_one_version_replay.sh --working-tree",
    "tests": [r["test_name"] for r in records],
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[fss-199] PASS: {len(records)} 14-field JSONL records validated; summary -> {summary_path}")
PY
