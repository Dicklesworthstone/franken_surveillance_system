#!/usr/bin/env bash
# DOC-045 — Secure Signed Updates, Anti-Rollback, Provenance, Staged Activation & Revocation E2E.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="working-tree"
if [[ "${1:-}" == "--working-tree" ]]; then
  MODE="working-tree"
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/doc-045/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[doc-045] Stage 1/3: Unit, minisign Ed25519 threshold, anti-rollback, revocation, and fault tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_doc_045_signed_updates.py" -v

echo "[doc-045] Stage 2/3: Run live Cargo.lock-bound signed updates & fault lifecycle qualification"
python3 "$ROOT/scripts/signed_updates_lifecycle.py" --repo-root "$ROOT" --out-dir "$OUT_DIR"

echo "[doc-045] Stage 3/3: Validate 14-field JSONL records and emit summary receipt"
SUMMARY_PATH="$ROOT/qualification-artifacts/doc-045/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" "$MODE" <<'PY'
import hashlib, json, pathlib, sys

out_dir = pathlib.Path(sys.argv[1])
summary_path = pathlib.Path(sys.argv[2])
stamp = sys.argv[3]
mode = sys.argv[4]

jsonl_path = out_dir / "doc_045_events.jsonl"
report_path = out_dir / "signed_updates_report.json"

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

report = json.loads(report_path.read_text(encoding="utf-8"))
if not report.get("allPassed"):
    raise SystemExit("DOC-045 report did not pass")

summary = {
    "requirementId": "DOC-045",
    "beadId": "fss-x4a.5.45",
    "status": "passed",
    "timestampUtc": stamp,
    "mode": mode,
    "signatureAlgorithm": report["signatureAlgorithm"],
    "signatureThreshold": report["signatureThreshold"],
    "lifecycleStates": report["lifecycleStates"],
    "cargoLockDigest": report["cargoLockDigest"],
    "cargoLockPackageCount": report["cargoLockPackageCount"],
    "jsonlRecordCount": len(records),
    "reportDigest": report["reportDigest"],
    "reportPath": str(report_path),
    "jsonlPath": str(jsonl_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl_path.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/doc_045_signed_updates.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[doc-045] PASS: {len(records)} 14-field JSONL records verified; reportDigest={report['reportDigest']}; summary -> {summary_path}")
PY
