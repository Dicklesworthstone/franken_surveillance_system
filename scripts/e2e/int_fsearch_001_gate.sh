#!/usr/bin/env bash
# INT-FSEARCH-001 (`fss-x4a.27.56.14`) — Complete frankensearch Integration Admission Gate.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/int-fsearch-001/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[int-fsearch-001] Stage 1/3: Gate membership/fault/drift tests + live production-closure checkers"
python3 -m unittest discover -s "$ROOT/tests" -p "test_int_admission_gates.py" -v
python3 "$ROOT/scripts/unsafe_prohibition_checker.py" --quiet
python3 "$ROOT/scripts/asupersync_concurrency_guard.py"

echo "[int-fsearch-001] Stage 2/3: Evaluate INT-FSEARCH-001 fence, sibling pin, 3 member proofs & emit root-last receipt"
python3 "$ROOT/scripts/int_gate_verifier.py" --gate INT-FSEARCH-001 --repo-root "$ROOT" --out-dir "$OUT_DIR"

echo "[int-fsearch-001] Stage 3/3: Validate 14-field JSONL records and emit aggregate summary"
SUMMARY_PATH="$ROOT/qualification-artifacts/int-fsearch-001/summary_${STAMP}.json"
python3 - "$OUT_DIR" "$SUMMARY_PATH" "$STAMP" <<'PY'
import hashlib, json, pathlib, sys
out_dir, summary_path, stamp = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
jsonl = out_dir / "int_fsearch_001_events.jsonl"
receipt_path = out_dir / "int_fsearch_001_gate_receipt.json"
req = {
    "test_id", "phase", "seed", "schedule_id", "anchor_root",
    "authority_scope", "generations", "expected_outcome", "actual_outcome",
    "duration_ms", "resource_vector", "artifact_hash", "failure_identity", "repro_cmd",
}
recs = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
for i, r in enumerate(recs, 1):
    miss = sorted(req - set(r))
    if miss or r["failure_identity"] != "none":
        raise SystemExit(f"invalid record {i}: miss={miss} fail={r.get('failure_identity')}")
rec_doc = json.loads(receipt_path.read_text(encoding="utf-8"))
summary = {
    "gateId": "INT-FSEARCH-001",
    "beadId": "fss-x4a.27.56.14",
    "status": "admitted",
    "timestampUtc": stamp,
    "exactMemberIds": rec_doc["exactMemberIds"],
    "fenceDigest": rec_doc["fenceDigest"],
    "aggregateGateRoot": rec_doc["aggregateGateRoot"],
    "jsonlRecordCount": len(recs),
    "receiptPath": str(receipt_path),
    "jsonlSha256": "sha256:" + hashlib.sha256(jsonl.read_bytes()).hexdigest(),
    "reproCmd": "bash scripts/e2e/int_fsearch_001_gate.sh --working-tree",
}
summary_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(f"[int-fsearch-001] PASS: {len(recs)} 14-field JSONL records verified; aggregateGateRoot={rec_doc['aggregateGateRoot']}; summary -> {summary_path}")
PY
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"
