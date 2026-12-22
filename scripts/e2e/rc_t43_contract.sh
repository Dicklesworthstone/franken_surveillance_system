#!/usr/bin/env bash
# RC-T43 — Bounded, noninteractive proof runner for RC-50 (owner-corpus negative controls).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T43_LOG_DIR:-$ROOT/qualification-artifacts/rc-t43}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t43_contract.sh" \
  --bead-id "RC-T43" \
  --case "rc_t43_owner_corpus_controls" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t43_attempts.jsonl" \
  --log-name "rc_t43_run.log" \
  --require-bin "FSS_BIN" \
  --py-test "tests/test_rc_t14_smoke.py" \
  --py-test "tests/test_rc_t43_owner_corpus_controls.py"
