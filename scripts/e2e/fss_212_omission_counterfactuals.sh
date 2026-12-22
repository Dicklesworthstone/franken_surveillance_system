#!/usr/bin/env bash
# FSS-212 (`fss-x4a.24.12`) E2E Qualification Script:
# Exhaustive omission counterfactual proof suite across all 6 epistemic boundary states,
# protected WorldEnvelope residuals, hard clamps, open obligations, tight-budget compression,
# SourceOmissions + priced ExpansionHandles, H0-H2 hydration revalidation & handle non-rebinding,
# root-last HandoffCapsule continuity, and WorldEnvelope decision-invariance + drift refusal.
#
# Usage:
#   scripts/e2e/fss_212_omission_counterfactuals.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-212"
RUN_LOG_DIR="${OUT_DIR}/run_${RUN_ID}"
mkdir -p "${RUN_LOG_DIR}"

export RCH_ENABLED=false
export FSS_TEST_LOG_DIR="${RUN_LOG_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"

echo "[fss-212] Stage 1/3: Clippy -D warnings on FSS-212 omission counterfactual contract suite"
cargo clippy --locked --offline -j 8 -p fss-reference \
  --test fss_212_omission_counterfactual_contract -- -D warnings

echo "[fss-212] Stage 2/3: Run FSS-212 omission counterfactual, hydration & handoff contract suite"
cargo test --locked --offline -j 8 -p fss-reference \
  --test fss_212_omission_counterfactual_contract -- --nocapture

echo "[fss-212] Stage 3/3: Validate 14-field JSONL records and emit FSS-212 summary receipt"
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

jsonl_files = sorted(log_dir.glob("*.jsonl"))
if not jsonl_files:
    raise SystemExit(f"no JSONL logs emitted in {log_dir}")

records = []
for path in jsonl_files:
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        obj = json.loads(raw)
        missing = [k for k in required if k not in obj]
        if missing:
            raise SystemExit(f"{path}:{idx} missing fields: {missing}")
        if obj["outcome"] not in ("ok", "pass"):
            raise SystemExit(f"{path}:{idx} non-ok outcome: {obj['outcome']}")
        if obj["bead_id"] != "fss-x4a.24.12":
            raise SystemExit(f"{path}:{idx} unexpected bead_id: {obj['bead_id']}")
        records.append(obj)

if len(records) < 3:
    raise SystemExit(f"expected >= 3 FSS-212 JSONL records, got {len(records)}")

summary = {
    "bead_id": "FSS-212",
    "bead_ref": "fss-x4a.24.12",
    "run_id": run_id,
    "status": "pass",
    "records_validated": len(records),
    "jsonl_files": [str(p) for p in jsonl_files],
    "repro_command": "bash scripts/e2e/fss_212_omission_counterfactuals.sh --working-tree",
    "tests": [r["test_name"] for r in records],
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[fss-212] PASS: {len(records)} 14-field JSONL records validated; summary -> {summary_path}")
PY
