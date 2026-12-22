#!/usr/bin/env bash
# RC-T67 — Bounded, noninteractive proof runner for RC-74 (world/absence parity).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T67_LOG_DIR:-$ROOT/qualification-artifacts/rc-t67}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t67_contract.sh" \
  --bead-id "RC-T67" \
  --case "rc_t67_world_absence_parity" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t67_attempts.jsonl" \
  --log-name "rc_t67_cargo.log" \
  --pre-script "scripts/schema_validate.py" \
  --pre-script "scripts/semantic_plane_checker.py" \
  --require-file "crates/fss-cli/tests/rc_t67_world_absence_parity.rs" \
  --cargo-test "fss-cli:test:rc_t67_world_absence_parity"
