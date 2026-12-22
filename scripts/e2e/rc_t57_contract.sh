#!/usr/bin/env bash
# RC-T57 — Bounded, noninteractive proof runner for RC-64 (frozen source propagation).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T57_LOG_DIR:-$ROOT/qualification-artifacts/rc-t57}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t57_contract.sh" \
  --bead-id "RC-T57" \
  --case "rc_t57_frozen_source_propagation" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t57_attempts.jsonl" \
  --log-name "rc_t57_cargo.log" \
  --require-file "crates/fss-daemon/tests/sensor_health_contract.rs" \
  --require-file "crates/fss-cli/tests/historical_health_cli.rs" \
  --cargo-test "fss-daemon:test:sensor_health_contract" \
  --cargo-test "fss-cli:test:historical_health_cli"
