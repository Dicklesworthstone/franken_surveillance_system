#!/usr/bin/env bash
# DOC-012 — Graph-Complete Export, Deletion, Legal Hold, Cryptographic Erasure & Transparency E2E.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/doc-012/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[doc-012] Stage 1/3: Unit, shared-key, plaintext-residual, hold, cancel, and commit tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_doc_012_graph_erasure.py" -v

echo "[doc-012] Stage 2/3: Run DOC-012 9-class graph-complete erasure & transparency qualification"
python3 "$ROOT/scripts/graph_complete_erasure_transparency.py" --repo-root "$ROOT" --out-dir "$OUT_DIR"

echo "[doc-012] Stage 3/3: Validate 14-field JSONL records and emit summary receipt"
SUMMARY_PATH="$ROOT/qualification-artifacts/doc-012/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" <<'PY'
import hashlib, json, pathlib, sys
out_dir, summary_path, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
jsonl = out_dir / "doc_012_events.jsonl"
report_path = out_dir / "graph_complete_erasure_report.json"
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
    "requirementId": "DOC-012",
    "beadId": "fss-x4a.5.12",
    "status": "passed",
    "timestampUtc": stamp,
    "nodeClassesCovered": rep["nodeClassesCovered"],
    "committedRoot": rep["committedRoot"],
    "jsonlRecordCount": len(recs),
    "reportDigest": rep["reportDigest"],
    "reportPath": str(report_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/doc_012_graph_complete_erasure.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[doc-012] PASS: {len(recs)} 14-field JSONL records verified; reportDigest={rep['reportDigest']}; summary -> {summary_path}")
PY
