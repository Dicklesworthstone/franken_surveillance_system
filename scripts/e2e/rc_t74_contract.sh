#!/usr/bin/env bash
# RC-T74 — Bounded, noninteractive proof runner for RC-81 (property exposure).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T74_LOG_DIR:-$ROOT/qualification-artifacts/rc-t74}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t74_contract.sh" \
  --bead-id "RC-T74" \
  --case "rc_t74_property_exposure" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t74_attempts.jsonl" \
  --log-name "rc_t74_cargo.log" \
  --pre-script "scripts/schema_validate.py" \
  --pre-script "scripts/architecture_registry_consistency.py" \
  --pre-script "scripts/sheaf_audit.py" \
  --require-file "crates/fss-cli/tests/rc_t74_property_exposure.rs" \
  --cargo-jobs "1" \
  --cargo-test "fss-cli:test:rc_t74_property_exposure"
