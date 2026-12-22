#!/usr/bin/env bash
# RC-T76 — Bounded, noninteractive proof runner for RC-83 (standing alert admission).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T76_LOG_DIR:-$ROOT/qualification-artifacts/rc-t76}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t76_contract.sh" \
  --bead-id "RC-T76" \
  --case "rc_t76_standing_alert_admission" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t76_attempts.jsonl" \
  --log-name "rc_t76_cargo.log" \
  --require-file "crates/fss-daemon/tests/standing_alerts_disjoint_tests.rs" \
  --cargo-test "fss-daemon:lib:supervisor_notifications::tests" \
  --cargo-test "fss-daemon:test:standing_alerts_disjoint_tests"
