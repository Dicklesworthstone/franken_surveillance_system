#!/usr/bin/env bash
# FSS-211 (`fss-x4a.24.11`) E2E Qualification Script:
# Semantic context packs, compression receipts, critical preservation, priced expansion handles,
# continuations, and omission-counterfactual verification across fss-reference and fss-search.
#
# Usage:
#   scripts/e2e/fss_211_context_packs_compression.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-211"
RUN_LOG_DIR="${OUT_DIR}/run_${RUN_ID}"
mkdir -p "${RUN_LOG_DIR}"

export RCH_ENABLED=false
export FSS_TEST_LOG_DIR="${RUN_LOG_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"

echo "[fss-211] Stage 1/4: Clippy -D warnings on fss-reference & fss-search context-pack contracts"
cargo clippy --locked --offline -j 8 -p fss-reference \
  --test fss_207_211_frame_grammar_compression_contract -- -D warnings
cargo clippy --locked --offline -j 8 -p fss-search \
  --test fss_174_deterministic_context_pack_contract -- -D warnings

echo "[fss-211] Stage 2/4: Run fss-reference SemanticContextPack & SemanticCompressionReceipt contract"
cargo test --locked --offline -j 8 -p fss-reference \
  --test fss_207_211_frame_grammar_compression_contract -- --nocapture

echo "[fss-211] Stage 3/4: Run fss-search deterministic context-pack score-ledger contract (FSS-174)"
cargo test --locked --offline -j 8 -p fss-search \
  --test fss_174_deterministic_context_pack_contract -- --nocapture

echo "[fss-211] Stage 4/4: Validate 14-field JSONL logs and emit summary receipt"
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
fss_211_records = 0
for path in sorted(log_dir.glob("*.jsonl")):
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        obj = json.loads(raw)
        missing = [k for k in required if k not in obj]
        if missing:
            raise SystemExit(f"{path}:{idx} missing fields: {missing}")
        if obj["outcome"] not in ("ok", "pass"):
            raise SystemExit(f"{path}:{idx} non-ok outcome: {obj['outcome']}")
        if obj["bead_id"] == "fss-x4a.24.11":
            fss_211_records += 1
        records.append(obj)

if fss_211_records < 1 or len(records) < 4:
    raise SystemExit(f"expected >= 1 FSS-211 and >= 4 total records, got {fss_211_records}/{len(records)}")

summary = {
    "bead_id": "FSS-211",
    "bead_ref": "fss-x4a.24.11",
    "run_id": run_id,
    "status": "pass",
    "records_validated": len(records),
    "fss_211_records": fss_211_records,
    "repro_command": "bash scripts/e2e/fss_211_context_packs_compression.sh --working-tree",
    "tests": [r["test_name"] for r in records],
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[fss-211] PASS: {len(records)} 14-field JSONL records validated; summary -> {summary_path}")
PY
