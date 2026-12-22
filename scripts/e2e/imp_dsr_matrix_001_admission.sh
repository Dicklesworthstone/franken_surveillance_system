#!/usr/bin/env bash
# IMP-DSR-MATRIX-001 (`fss-x4a.27.38`, gate `INT-DSR-002`) E2E Admission Qualification Script:
# Runs target_matrix unit suite + IMP-DSR-MATRIX-001 differential/fault/failure-boundary suite,
# validates 14-field JSONL records, and retains content-addressed summary receipt.
#
# Usage:
#   scripts/e2e/imp_dsr_matrix_001_admission.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/imp-dsr-matrix-001"
RUN_DIR="${OUT_DIR}/run_${RUN_ID}"
mkdir -p "${RUN_DIR}"

echo "[imp-dsr-matrix-001] Stage 1/3: Run target_matrix + IMP-DSR-MATRIX-001 unit & fault suites"
python3 -m unittest -v tests/test_target_matrix.py tests/test_imp_dsr_matrix_001_admission.py

echo "[imp-dsr-matrix-001] Stage 2/3: Run IMP-DSR-MATRIX-001 differential admission verifier"
SUMMARY_FILE="${OUT_DIR}/summary_${RUN_ID}.json"
JSONL_FILE="${RUN_DIR}/imp_dsr_matrix_001_${RUN_ID}.jsonl"
python3 scripts/imp_dsr_matrix_001_gate.py \
  --repo-root "${REPO_ROOT}" \
  --jsonl-out "${JSONL_FILE}" \
  --summary-out "${SUMMARY_FILE}" \
  --run-id "${RUN_ID}" > /dev/null

echo "[imp-dsr-matrix-001] Stage 3/3: Validate 14-field structured JSONL logs"
python3 - "${JSONL_FILE}" "${SUMMARY_FILE}" <<'PY'
import json
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
required = [
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
]
records = []
for idx, raw in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), 1):
    if not raw.strip():
        continue
    obj = json.loads(raw)
    missing = [k for k in required if k not in obj]
    if missing:
        raise SystemExit(f"{jsonl_path}:{idx} missing fields: {missing}")
    if obj["outcome"] not in ("ok", "pass"):
        raise SystemExit(f"{jsonl_path}:{idx} non-ok outcome: {obj['outcome']}")
    if obj["bead_id"] != "fss-x4a.27.38":
        raise SystemExit(f"{jsonl_path}:{idx} unexpected bead_id: {obj['bead_id']}")
    records.append(obj)

if len(records) < 3:
    raise SystemExit(f"expected >= 3 IMP-DSR-MATRIX-001 JSONL records, got {len(records)}")

summary = json.loads(summary_path.read_text(encoding="utf-8"))
print(f"[imp-dsr-matrix-001] PASS: {len(records)} 14-field JSONL records verified; proofDigest={summary['proofDigest']}; summary -> {summary_path}")
PY
