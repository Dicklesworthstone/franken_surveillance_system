#!/usr/bin/env bash
# FSS-243 (`fss-x4a.24.43`) E2E Qualification Script:
# Deterministic reference `WorldEnvelopeBuilder`, absence certification, protected residual
# preservation, shared-failure-domain alerts, action classification, transitions, revalidation,
# `FSSWENV1` v1 durable codec, and CLI wire `world_envelope_truth_tests`.
#
# Usage:
#   scripts/e2e/fss_243_world_envelope_builder.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-243"
RUN_LOG_DIR="${OUT_DIR}/run_${RUN_ID}"
mkdir -p "${RUN_LOG_DIR}"

export RCH_ENABLED=false
export FSS_TEST_LOG_DIR="${RUN_LOG_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"

echo "[fss-243] Stage 1/4: Clippy -D warnings on fss-reference & fss-cli WorldEnvelope contracts"
cargo clippy --locked --offline -j 8 -p fss-reference \
  --test fss_243_world_envelope_builder_contract -- -D warnings
cargo clippy --locked --offline -j 8 -p fss-cli \
  --test world_envelope_truth_tests -- -D warnings

echo "[fss-243] Stage 2/4: Run fss-reference deterministic WorldEnvelopeBuilder contract suite"
cargo test --locked --offline -j 8 -p fss-reference \
  --test fss_243_world_envelope_builder_contract -- --nocapture

echo "[fss-243] Stage 3/4: Run fss-cli wire world_envelope_truth_tests"
cargo test --locked --offline -j 8 -p fss-cli \
  --test world_envelope_truth_tests -- --nocapture

echo "[fss-243] Stage 4/4: Validate 14-field structured JSONL logs and emit summary receipt"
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
fss_243_records = 0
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
        if obj["bead_id"] == "fss-x4a.24.43":
            fss_243_records += 1
        records.append(obj)

if fss_243_records < 2 or len(records) < 3:
    raise SystemExit(f"expected >= 2 FSS-243 records and >= 3 total, got {fss_243_records}/{len(records)}")

summary = {
    "bead_id": "FSS-243",
    "bead_ref": "fss-x4a.24.43",
    "run_id": run_id,
    "status": "pass",
    "records_validated": len(records),
    "fss_243_records": fss_243_records,
    "jsonl_files": [str(p) for p in jsonl_files],
    "repro_command": "bash scripts/e2e/fss_243_world_envelope_builder.sh --working-tree",
    "tests": [r["test_name"] for r in records],
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[fss-243] PASS: {len(records)} 14-field JSONL records validated; summary -> {summary_path}")
PY
