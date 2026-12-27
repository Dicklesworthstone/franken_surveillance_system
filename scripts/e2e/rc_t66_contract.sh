#!/usr/bin/env bash
# RC-T66 — Bounded, noninteractive proof runner for RC-73 (native v2 deployment backup & restore).
set -Eeuo pipefail

if [[ "${1:-}" == "--list" ]]; then
  if (($# != 1)); then
    echo "Usage: $0 [--list | git-ref]" >&2
    exit 2
  fi
  echo "rc_t66_v2_backup_contract"
  echo "deployment_backup_contract"
  echo "deployment_backup_cli"
  echo "test_rc_t66_native_v2_backup"
  echo "test_rc_t66_stopped_daemon"
  exit 0
fi

if (($# > 1)); then
  echo "Usage: $0 [--list | git-ref]" >&2
  exit 2
fi
REF="${1:-HEAD}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${FSS_RC_T66_LOG_DIR:-$ROOT/qualification-artifacts/rc-t66}"

exec python3 -B "$ROOT/scripts/e2e/rc_runner_guard.py" \
  --run \
  --repo "$ROOT" \
  --ref "$REF" \
  --runner "scripts/e2e/rc_t66_contract.sh" \
  --bead-id "RC-T66" \
  --case "rc_t66_native_v2_backup" \
  --out-dir "$OUT_DIR" \
  --jsonl-name "rc_t66_attempts.jsonl" \
  --log-name "rc_t66_run.log" \
  --require-bin "FSS_BIN" \
  --require-bin "FSS_DAEMON_BIN" \
  --require-file "crates/fss-reference/tests/rc_t66_v2_backup_contract.rs" \
  --require-file "crates/fss-reference/tests/deployment_backup_contract.rs" \
  --require-file "crates/fss-cli/tests/deployment_backup_cli.rs" \
  --cargo-test "fss-reference:test:rc_t66_v2_backup_contract" \
  --cargo-test "fss-reference:test:deployment_backup_contract" \
  --cargo-test "fss-cli:test:deployment_backup_cli" \
  --py-test "tests/test_rc_t66_native_v2_backup.py" \
  --py-test "tests/test_rc_t66_stopped_daemon.py"
