#!/usr/bin/env bash
# RC-T52 — Bounded, noninteractive proof runner for RC-59 (compact hydration handles).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T52_LOG_DIR:-$ROOT/qualification-artifacts/rc-t52}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t52_contract.sh" \
  --bead-id "RC-T52" \
  --case "rc_t52_compact_hydration_handles" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t52_attempts.jsonl" \
  --log-name "rc_t52_cargo.log" \
  --pre-script "scripts/schema_validate.py" \
  --pre-script "scripts/architecture_registry_consistency.py" \
  --require-file "crates/fss-cli/tests/compact_envelope_tests.rs" \
  --require-file "crates/fss-cli/tests/rc_t73_compact_wire_contract.rs" \
  --cargo-test "fss-cli:test:compact_envelope_tests" \
  --cargo-test "fss-cli:test:rc_t73_compact_wire_contract"
