#!/usr/bin/env bash
# RC-T72 — Bounded, noninteractive proof runner for RC-79 (offline closed schema bundle).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T72_LOG_DIR:-$ROOT/qualification-artifacts/rc-t72}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t72_contract.sh" \
  --bead-id "RC-T72" \
  --case "rc_t72_offline_schema_bundle" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t72_attempts.jsonl" \
  --log-name "rc_t72_run.log" \
  --require-bin "FSS_BIN" \
  --pre-script "scripts/schema_validate.py" \
  --pre-script "scripts/architecture_registry_consistency.py" \
  --py-test "tests/test_rc_t72_offline_schema_bundle.py"
