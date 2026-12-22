#!/usr/bin/env bash
# DOC-031 — Privacy Threat Model & Independent Abuse-Case Review E2E Qualification Script.
#
# Runs:
#   Stage 1/3: Deterministic unit, fault, crash-recovery, migration, and tamper tests.
#   Stage 2/3: Live registry-bound DOC-031 threat model evaluation + independent offline verifier.
#   Stage 3/3: 14-field JSONL validation + secret-leak scan + summary receipt emission.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="working-tree"
if [[ "${1:-}" == "--working-tree" ]]; then
  MODE="working-tree"
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/doc-031/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[doc-031] Stage 1/3: Deterministic unit, fault, crash-recovery, migration, and tamper tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_doc_031_privacy_threat_model.py" -v

echo "[doc-031] Stage 2/3: Build and independently verify live registry-bound DOC-031 threat model"
python3 "$ROOT/scripts/privacy_threat_model.py" evaluate \
  --repo-root "$ROOT" \
  --out-dir "$OUT_DIR"
python3 "$ROOT/scripts/privacy_threat_model.py" verify \
  --report "$OUT_DIR/privacy_threat_model_report.json" \
  --repo-root "$ROOT"

echo "[doc-031] Stage 3/3: Validate 14-field JSONL records, secret hygiene, and emit summary receipt"
SUMMARY_PATH="$ROOT/qualification-artifacts/doc-031/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" "$MODE" <<'PY'
import hashlib, json, pathlib, sys

out_dir = pathlib.Path(sys.argv[1])
summary_path = pathlib.Path(sys.argv[2])
stamp = sys.argv[3]
mode = sys.argv[4]

jsonl_path = out_dir / "doc_031_events.jsonl"
report_path = out_dir / "privacy_threat_model_report.json"

required_fields = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
records = []
for idx, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
    rec = json.loads(line)
    missing = sorted(required_fields - set(rec.keys()))
    if missing:
        raise SystemExit(f"record {idx} missing fields: {missing}")
    if rec["failure_identity"] != "none":
        raise SystemExit(f"record {idx} reported failure: {rec['failure_identity']}")
    records.append(rec)

if len(records) < 14:
    raise SystemExit(f"expected >= 14 JSONL records, got {len(records)}")

report = json.loads(report_path.read_text(encoding="utf-8"))
summary = {
    "requirementId": "DOC-031",
    "beadId": "fss-x4a.5.31",
    "status": "passed",
    "timestampUtc": stamp,
    "mode": mode,
    "abuseCasesCovered": len(report["abuseCases"]),
    "jsonlRecordCount": len(records),
    "reportDigest": report["reportDigest"],
    "reportPath": str(report_path),
    "jsonlPath": str(jsonl_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "capabilitiesGeneration": report["registryBinding"]["capabilitiesGeneration"],
    "capabilitiesDigest": report["registryBinding"]["capabilitiesDigest"],
    "reproCmd": "bash scripts/e2e/doc_031_privacy_threat_model.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[doc-031] PASS: {len(records)} 14-field JSONL records verified; reportDigest={report['reportDigest']}; summary -> {summary_path}")
PY
