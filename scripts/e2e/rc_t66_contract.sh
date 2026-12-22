#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

if [[ "${1:-}" == "--list" ]]; then
  echo "rc_t66_v2_backup_contract"
  echo "deployment_backup_contract"
  echo "deployment_backup_cli"
  echo "test_rc_t66_native_v2_backup"
  exit 0
fi

python3 -B -m unittest -v tests/test_rc_t66_native_v2_backup.py
