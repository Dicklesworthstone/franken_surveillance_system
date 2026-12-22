#!/usr/bin/env bash
# DOC-026 (`fss-x4a.5.26`) E2E Qualification Script:
# Builds the 7-chapter root-last qualified release proof book, verifies it via the
# independent offline public verifier, runs the full fault/tamper/expiry/extra-file/authority
# unit suite, and validates 14-field JSONL logs -> qualification-artifacts/doc-026/summary_*.json.
#
# Usage:
#   scripts/e2e/doc_026_release_proof_book.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/doc-026"
BOOK_DIR="${OUT_DIR}/proof_book_${RUN_ID}"
JSONL_FILE="${OUT_DIR}/doc_026_${RUN_ID}.jsonl"
mkdir -p "${OUT_DIR}"

echo "[doc-026] Stage 1/3: Run DOC-026 release proof book unit, tamper, expiry & authority suite"
python3 -m unittest -v tests/test_doc_026_release_proof_book.py

echo "[doc-026] Stage 2/3: Build 7-chapter root-last release proof book and verify offline"
python3 scripts/release_proof_book.py build \
  --repo-root "${REPO_ROOT}" \
  --book-dir "${BOOK_DIR}" \
  --run-id "${RUN_ID}" \
  --jsonl-out "${JSONL_FILE}" > /dev/null

python3 scripts/release_proof_book.py verify \
  --book-dir "${BOOK_DIR}" \
  --as-of-utc "2026-12-20T12:00:00Z" \
  --run-id "${RUN_ID}" \
  --jsonl-out "${JSONL_FILE}"

echo "[doc-026] Stage 3/3: Validate 14-field structured JSONL logs and emit summary receipt"
SUMMARY_FILE="${OUT_DIR}/summary_${RUN_ID}.json"
python3 - "${JSONL_FILE}" "${BOOK_DIR}" "${SUMMARY_FILE}" "${RUN_ID}" <<'PY'
import json
import sys
from pathlib import Path

jsonl_path = Path(sys.argv[1])
book_dir = Path(sys.argv[2])
summary_path = Path(sys.argv[3])
run_id = sys.argv[4]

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
    if obj["bead_id"] != "fss-x4a.5.26":
        raise SystemExit(f"{jsonl_path}:{idx} unexpected bead_id: {obj['bead_id']}")
    records.append(obj)

if len(records) < 2:
    raise SystemExit(f"expected >= 2 DOC-026 JSONL records, got {len(records)}")

root = json.loads((book_dir / "proof_book_root.json").read_text(encoding="utf-8"))
summary = {
    "bead_id": "DOC-026",
    "bead_ref": "fss-x4a.5.26",
    "run_id": run_id,
    "status": "pass",
    "book_dir": str(book_dir),
    "root_digest": root["rootDigest"],
    "authoritative_public_release_granted": root["authoritativePublicReleaseGranted"],
    "exclusions": root["exclusions"],
    "records_validated": len(records),
    "repro_command": "bash scripts/e2e/doc_026_release_proof_book.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[doc-026] PASS: {len(records)} 14-field JSONL records verified; rootDigest={root['rootDigest']}; summary -> {summary_path}")
PY
