#!/usr/bin/env bash
# FSS-200 (`fss-x4a.26.20`) E2E Qualification Script:
# Executes the first full local DSR release rehearsal from a clean `git archive HEAD` snapshot,
# verifies positive offline 2-target resume + SBOM + separated signing + upload + download-verify
# + root-last publication, retains honest live host & exercised negative evidence (capacity gate,
# unconfigured non-Linux native hosts, partial matrix refusal, dirty snapshot, SBOM tamper,
# corrupt download, lost-ACK indeterminate, cancelled boundary, tampered receipt), runs the
# FSS-200 unit/fault test suite, and verifies the retained bundle standalone.
#
# Usage:
#   scripts/e2e/fss_200_local_dsr_release_rehearsal.sh [--working-tree]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/qualification-artifacts/fss-200"
BUNDLE_DIR="${OUT_DIR}/rehearsal_${RUN_ID}"
mkdir -p "${OUT_DIR}"

echo "[fss-200] Stage 1/3: Execute full local DSR release rehearsal and retain negative-evidence bundle"
python3 scripts/dsr_release_rehearsal.py run \
  --repo-root "${REPO_ROOT}" \
  --bundle-dir "${BUNDLE_DIR}" \
  --run-id "${RUN_ID}" > /dev/null

echo "[fss-200] Stage 2/3: Run FSS-200 DSR release rehearsal unit, tamper & negative-fault test suite"
FSS_200_EXISTING_BUNDLE="${BUNDLE_DIR}" python3 -m unittest -v tests/test_fss_200_dsr_release_rehearsal.py

echo "[fss-200] Stage 3/3: Independently verify retained bundle & validate 14-field JSONL records"
python3 scripts/dsr_release_rehearsal.py verify --bundle-dir "${BUNDLE_DIR}"

SUMMARY_FILE="${OUT_DIR}/summary_${RUN_ID}.json"
python3 - "${BUNDLE_DIR}" "${SUMMARY_FILE}" "${RUN_ID}" <<'PY'
import json
import sys
from pathlib import Path

bundle_dir = Path(sys.argv[1])
summary_path = Path(sys.argv[2])
run_id = sys.argv[3]

required = [
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
]
jsonl_path = bundle_dir / "fss_200_dsr_rehearsal.jsonl"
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
    if obj["bead_id"] != "fss-x4a.26.20":
        raise SystemExit(f"{jsonl_path}:{idx} unexpected bead_id: {obj['bead_id']}")
    records.append(obj)

if len(records) < 9:
    raise SystemExit(f"expected >= 9 FSS-200 JSONL records, got {len(records)}")

receipt = json.loads((bundle_dir / "rehearsal_receipt.json").read_text(encoding="utf-8"))
summary = {
    "bead_id": "FSS-200",
    "bead_ref": "fss-x4a.26.20",
    "run_id": run_id,
    "status": receipt["status"],
    "authoritative_public_release_granted": receipt["authoritativePublicReleaseGranted"],
    "bundle_dir": str(bundle_dir),
    "bundle_digest": receipt["bundleDigest"],
    "records_validated": len(records),
    "negative_evidence_count": receipt["negativeEvidenceCount"],
    "exclusions": receipt["exclusions"],
    "repro_command": "bash scripts/e2e/fss_200_local_dsr_release_rehearsal.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print(f"[fss-200] PASS: {len(records)} 14-field JSONL records + {receipt['negativeEvidenceCount']} negative-evidence items verified; summary -> {summary_path}")
PY
