#!/usr/bin/env bash
# Shared native RTSP reconnect recovery qualification and cold-process harness (FSS-193).
set -euo pipefail

cd "$(dirname "$0")/.."

TOOLCHAIN="${FSS_TOOLCHAIN:-+nightly-2026-12-07}"
STAGE="${1:-all}"
OUT_DIR="${2:-${RUNNER_TEMP:-target}/recovery-evidence}"

run_qualify() {
  mkdir -p "$OUT_DIR"
  bash scripts/qualify.sh --lane rust --receipt-dir "$OUT_DIR/qualification"
}

run_cold_recovery() {
  mkdir -p "$OUT_DIR"
  unset FSS_MULTICALL_ARGV0
  work="$(mktemp -d "${TMPDIR:-/tmp}/fss-reconnect.XXXXXX")"
  trap 'rm -rf "$work"' EXIT
  cargo "${TOOLCHAIN}" build --locked --offline -p fss-cli --bin fss \
    --message-format=json-render-diagnostics > "$OUT_DIR/build.jsonl"
  python3 -B scripts/package_cli.py "$work/bin" --alias fss-capture-rtsp < "$OUT_DIR/build.jsonl"
  python3 -B tests/test_rtsp_reconnect_recovery.py "$work/bin/fss-capture-rtsp" 2>&1 | tee "$OUT_DIR/cold-process.log"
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
