#!/usr/bin/env bash
# E2E proof-family qualification for TEST-ASSOCIATION-001 (`fss-x4a.28.15`, mandatory before GATE-080):
#   "cross-camera ID precision/recall under occlusion and timing error"
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

export RCH_ENABLED=false
export CARGO_NET_OFFLINE=true
export RUSTUP_AUTO_INSTALL=0

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="$ROOT/qualification-artifacts/test-association-001/run_${STAMP}"
mkdir -p "$OUT_DIR"

echo "[test-association-001] Stage 1/3: Fail-closed manifest builder/verifier unit & fault tests"
python3 -m unittest discover -s "$ROOT/tests" -p "test_association_001_manifest.py" -v

echo "[test-association-001] Stage 2/3: Execute all 4 normative pillars (20 compiled Rust suites + secret scan) & build content-addressed manifest"
python3 "$ROOT/scripts/test_association_001_manifest.py" run \
  --repo-root "$ROOT" \
  --run-dir "$OUT_DIR" \
  --stamp "$STAMP"

echo "[test-association-001] Stage 3/3: Standalone GATE-080 manifest verification & summary publication"
python3 "$ROOT/scripts/test_association_001_manifest.py" verify --manifest "$OUT_DIR/manifest.json"
python3 "$ROOT/scripts/secret_leak_scan.py" --path "$OUT_DIR"

SUMMARY_PATH="$ROOT/qualification-artifacts/test-association-001/summary_${STAMP}.json"
python3 - "$OUT_DIR/manifest.json" "$SUMMARY_PATH" "$STAMP" <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
summary_path = pathlib.Path(sys.argv[2])
summary = {
    "proofFamilyId": "TEST-ASSOCIATION-001",
    "beadId": "fss-x4a.28.15",
    "gateId": "GATE-080",
    "owningLane": "QL-GEOMETRY-001",
    "status": "passed",
    "timestampUtc": sys.argv[3],
    "manifestPath": sys.argv[1],
    "manifestDigest": m["manifestDigest"],
    "totalRustTestsPassed": m["totalRustTestsPassed"],
    "stageCount": len(m["stages"]),
    "jsonlRecordCount": m["jsonlRecordCount"],
    "jsonlDigest": m["jsonlDigest"],
    "reproCmd": "bash scripts/e2e/test_association_001.sh --working-tree",
}
tmp = summary_path.with_suffix(".json.tmp")
tmp.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
tmp.replace(summary_path)
print(f"[test-association-001] PASS: {m['totalRustTestsPassed']} compiled Rust tests across {len(m['stages'])} stages; manifestDigest={m['manifestDigest']} -> {summary_path}")
PY
