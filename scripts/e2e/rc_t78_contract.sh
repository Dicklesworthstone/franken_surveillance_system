#!/usr/bin/env bash
# RC-T78 — Bounded, noninteractive proof runner for RC-85 (follow feasibility).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T78_LOG_DIR:-$ROOT/qualification-artifacts/rc-t78}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t78_contract.sh" \
  --bead-id "RC-T78" \
  --case "rc_t78_follow_feasibility" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t78_attempts.jsonl" \
  --log-name "rc_t78_run.log" \
  --require-bin "FSS_BIN" \
  --require-bin "FSS_MCP_BIN" \
  --py-test "tests/test_rc_t78_follow_feasibility.py"
