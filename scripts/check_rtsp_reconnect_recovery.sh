#!/usr/bin/env bash
# Shared native RTSP reconnect recovery qualification and cold-process harness (FSS-193).
set -euo pipefail

cd "$(dirname "$0")/.."

TOOLCHAIN="${FSS_TOOLCHAIN:-+nightly-2026-08-31}"
STAGE="${1:-all}"
OUT_DIR="${2:-${RUNNER_TEMP:-target}/recovery-evidence}"

run_qualify() {
  mkdir -p "$OUT_DIR"
  bash scripts/qualify.sh --lane rust --receipt-dir "$OUT_DIR/qualification"
}

run_cold_recovery() {
  mkdir -p "$OUT_DIR"
  cargo "${TOOLCHAIN}" build --locked --offline -p fss-cli --bin fss-capture-rtsp \
    --message-format=json > "$OUT_DIR/build.jsonl"
  binary="$(python3 - "$OUT_DIR/build.jsonl" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1], encoding="utf-8")]
paths = [
    row["executable"]
    for row in rows
    if row.get("reason") == "compiler-artifact"
    and row.get("target", {}).get("name") == "fss-capture-rtsp"
    and row.get("executable")
]
if not paths:
    raise SystemExit("fss-capture-rtsp executable not found in cargo build output")
print(paths[-1])
PY
)"
  python3 -B tests/test_rtsp_reconnect_recovery.py "$binary" 2>&1 | tee "$OUT_DIR/cold-process.log"
}

case "$STAGE" in
  qualify)
    run_qualify
    ;;
  cold-recovery)
    run_cold_recovery
    ;;
  all)
    run_qualify
    run_cold_recovery
    ;;
  *)
    echo "Usage: $0 [all|qualify|cold-recovery] [evidence-dir]" >&2
    exit 2
    ;;
esac
