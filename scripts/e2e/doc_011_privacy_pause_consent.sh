#!/usr/bin/env bash
# DOC-011 — Privacy Pause, Resident/Guest/Child/Bystander Controls & Consent Inventory E2E.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/doc-011/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[doc-011] Stage 1/3: Unit, pause-bounds, disclosure, revocation, and crash-recovery tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_doc_011_privacy_pause_consent.py" -v

echo "[doc-011] Stage 2/3: Run DOC-011 privacy pause & consent controls qualification"
python3 "$ROOT/scripts/privacy_pause_consent_controls.py" --repo-root "$ROOT" --out-dir "$OUT_DIR"

echo "[doc-011] Stage 3/3: Validate 14-field JSONL records and emit summary receipt"
SUMMARY_PATH="$ROOT/qualification-artifacts/doc-011/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" <<'PY'
import hashlib, json, pathlib, sys
out_dir, summary_path, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
jsonl = out_dir / "doc_011_events.jsonl"
report_path = out_dir / "privacy_pause_consent_report.json"
req = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
for i, r in enumerate(recs, 1):
    miss = sorted(req - set(r))
    if miss or r["failure_identity"] != "none":
        raise SystemExit(f"record {i} invalid: miss={miss} fail={r.get('failure_identity')}")
rep = json.loads(report_path.read_text(encoding="utf-8"))
summary = {
    "requirementId": "DOC-011",
    "beadId": "fss-x4a.5.11",
    "status": "passed",
    "timestampUtc": stamp,
    "privacyEpoch": rep["privacyEpoch"],
    "committedRoot": rep["committedRoot"],
    "jsonlRecordCount": len(recs),
    "reportDigest": rep["reportDigest"],
    "reportPath": str(report_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/doc_011_privacy_pause_consent.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[doc-011] PASS: {len(recs)} 14-field JSONL records verified; reportDigest={rep['reportDigest']}; summary -> {summary_path}")
PY
