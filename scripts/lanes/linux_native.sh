#!/usr/bin/env bash
# QL-LINUX-001 (`fss-x4a.29.12`) reusable native_release qualification lane for linux-x86_64.
# Invoked directly, via `dsr build --target linux/amd64`, scripts/qualify.sh, or portable workflows.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

BUNDLE_DIR="${FSS_LINUX_NATIVE_BUNDLE_DIR:-}"
CLEANUP_TMP=0
if [[ -z "$BUNDLE_DIR" ]]; then
  BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-ql-linux-001.XXXXXX")"
  CLEANUP_TMP=1
fi
cleanup() {
  if (( CLEANUP_TMP )) && [[ -d "$BUNDLE_DIR" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$BUNDLE_DIR"
  fi
}
trap cleanup EXIT

python3 "$ROOT/scripts/ql_native_lane.py" run \
  --repo-root "$ROOT" \
  --lane-id QL-LINUX-001 \
  --target x86_64-unknown-linux-gnu \
  --bundle-dir "$BUNDLE_DIR" \
  --host-id "${FSS_DSR_HOST_ID:-local-linux-x86_64-host}" \
  --seed "${FSS_NATIVE_SEED:-20260831}" > /dev/null

python3 "$ROOT/scripts/ql_native_lane.py" verify-bundle --lane-id QL-LINUX-001 --bundle-dir "$BUNDLE_DIR" --require-live-native-host > /dev/null
printf 'QL-LINUX-001 verified (scope=linux-x86_64, bundle=%s)\n' "$BUNDLE_DIR"
