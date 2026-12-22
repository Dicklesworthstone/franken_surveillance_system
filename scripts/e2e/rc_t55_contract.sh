#!/usr/bin/env bash
# RC-T55 — Bounded, noninteractive proof runner for RC-62 (AOP-014 doctor parity).
set -Eeuo pipefail

if (($# > 1)); then
  echo "Usage: $0 [git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T55_LOG_DIR:-$ROOT/qualification-artifacts/rc-t55}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t55_contract.sh" \
  --bead-id "RC-T55" \
  --case "rc_t55_aop014_doctor_parity" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t55_attempts.jsonl" \
  --log-name "rc_t55_cargo.log" \
  --pre-script "scripts/schema_validate.py" \
  --pre-script "scripts/architecture_registry_consistency.py" \
  --pre-script "scripts/sheaf_audit.py" \
  --require-file "crates/fss-cli/tests/rc_t55_aop014_doctor_parity.rs" \
  --cargo-jobs "1" \
  --cargo-test "fss-cli:test:rc_t55_aop014_doctor_parity"
