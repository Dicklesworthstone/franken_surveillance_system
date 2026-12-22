#!/usr/bin/env bash
# DOC-023 (`fss-x4a.5.23`) E2E Qualification Script:
# Empirically evaluates adjacent audio (franken_whisper), OCR (franken_ocr), simulation
# (frankensim), and diagram (frankenmermaid) prospective imports against FSS constitutional
# constraints (DEP-AUD-023, forbid(unsafe_code), INV-008, DEP-CLASS-F4, production-absence),
# runs unit/fault/tamper tests, and validates 14-field JSONL records.
#
# Usage:
#   scripts/e2e/doc_023_adjacent_import_eval.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/doc-023"
REPORT_FILE="${OUT_DIR}/summary_${RUN_ID}.json"
JSONL_FILE="${OUT_DIR}/doc_023_${RUN_ID}.jsonl"
mkdir -p "${OUT_DIR}"

echo "[doc-023] Stage 1/3: Run DOC-023 adjacent import evaluation unit & fault suite"
python3 -m unittest -v tests/test_doc_023_adjacent_import_eval.py

echo "[doc-023] Stage 2/3: Run empirical adjacent import evaluation across audio/OCR/sim/diagram"
python3 scripts/doc_023_adjacent_import_eval.py run \
  --repo-root "${REPO_ROOT}" \
  --projects-root "$(dirname "${REPO_ROOT}")" \
  --report-out "${REPORT_FILE}" \
  --jsonl-out "${JSONL_FILE}" \
  --run-id "${RUN_ID}" > /dev/null

python3 scripts/doc_023_adjacent_import_eval.py verify --report "${REPORT_FILE}"

echo "[doc-023] Stage 3/3: Validate 14-field structured JSONL logs"
python3 - "${JSONL_FILE}" "${REPORT_FILE}" <<'PY'
import json
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
report_path = Path(sys.argv[2])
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
    if obj["bead_id"] != "fss-x4a.5.23":
        raise SystemExit(f"{jsonl_path}:{idx} unexpected bead_id: {obj['bead_id']}")
    records.append(obj)

if len(records) < 5:
    raise SystemExit(f"expected >= 5 DOC-023 JSONL records (4 domains + Rust contracts), got {len(records)}")

doc = json.loads(report_path.read_text(encoding="utf-8"))
print(f"[doc-023] PASS: {len(records)} 14-field JSONL records verified; reportDigest={doc['reportDigest']}; summary -> {report_path}")
PY
