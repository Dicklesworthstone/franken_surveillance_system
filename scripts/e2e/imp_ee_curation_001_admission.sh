#!/usr/bin/env bash
# IMP-EE-CURATION-001 (`fss-x4a.27.30`, gate `INT-EE-002`) E2E Qualification & Admission Script:
# Verifies pinned eidetic_engine_cli design-transplant admission across all 5 pure-Rust fss-search
# operational-memory modules (FSS-171..175) plus registry pin, production-absence witness,
# held-out replay efficiency study, trauma-guard anti-pattern inversion, revival/hygiene audit,
# activation/rollback/deactivation lifecycle, and 14-field structured JSONL logs.
#
# Usage:
#   scripts/e2e/imp_ee_curation_001_admission.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/imp-ee-curation-001"
RUN_LOG_DIR="${OUT_DIR}/run_${RUN_ID}"
mkdir -p "${RUN_LOG_DIR}"

export RCH_ENABLED=false
export FSS_TEST_LOG_DIR="${RUN_LOG_DIR}"
export FSS_TEST_RUN_ID="${RUN_ID}"

echo "[imp-ee-curation-001] Stage 1/3: Clippy -D warnings on fss-search memory/curation admission suite"
cargo clippy --locked --offline -j 8 -p fss-search \
  --lib \
  --test fss_171_operational_memory_contract \
  --test fss_172_memory_decay_trauma_guard_contract \
  --test fss_173_memory_curation_contract \
  --test fss_174_deterministic_context_pack_contract \
  --test fss_175_memory_non_authority_proof_contract \
  --test imp_ee_admission_contract \
  -- -D warnings

echo "[imp-ee-curation-001] Stage 2/3: Run full FSS-171..175 + IMP-EE-CURATION-001 admission suite"
cargo test --locked --offline -j 8 -p fss-search \
  --test fss_171_operational_memory_contract \
  --test fss_172_memory_decay_trauma_guard_contract \
  --test fss_173_memory_curation_contract \
  --test fss_174_deterministic_context_pack_contract \
  --test fss_175_memory_non_authority_proof_contract \
  --test imp_ee_admission_contract \
  -- --nocapture

echo "[imp-ee-curation-001] Stage 3/3: Validate 14-field JSONL records and emit INT-EE-002 summary receipt"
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
imp_ee_records = 0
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
        if obj["bead_id"] == "fss-x4a.27.30":
            imp_ee_records += 1
        records.append(obj)

if imp_ee_records < 3 or len(records) < 10:
    raise SystemExit(f"expected >= 3 IMP-EE records and >= 10 total, got {imp_ee_records}/{len(records)}")

summary = {
    "import_id": "IMP-EE-CURATION-001",
    "gate": "INT-EE-002",
    "bead_ref": "fss-x4a.27.30",
    "sibling_project": "eidetic_engine_cli",
    "revision_pin": "sibling-audit:2026-08-31",
    "sibling_commit": "23d36d7d2199e1613de7a21af53e28336bcf2903",
    "run_id": run_id,
    "status": "pass",
    "records_validated": len(records),
    "imp_ee_records": imp_ee_records,
    "jsonl_files": [str(p) for p in jsonl_files],
    "repro_command": "bash scripts/e2e/imp_ee_curation_001_admission.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[imp-ee-curation-001] PASS: {len(records)} 14-field JSONL records ({imp_ee_records} admission) validated; summary -> {summary_path}")
PY
