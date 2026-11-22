#!/usr/bin/env bash
# QL-WINDOWS-001 (`fss-x4a.29.14`) reusable native_release qualification lane for windows-x86_64.
# Invoked directly on a native windows-x86_64 host (`dsr build --target windows/amd64`) or
# in explicit non-authoritative harness self-test mode (`FSS_NATIVE_EXECUTION_MODE=harness_self_test`).
# On a non-windows-x86_64 host in live mode, this lane ALWAYS fails closed (`unavailable_native_host`).
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

BUNDLE_DIR="${FSS_WINDOWS_NATIVE_BUNDLE_DIR:-}"
CLEANUP_TMP=0
if [[ -z "$BUNDLE_DIR" ]]; then
  BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-ql-windows-001.XXXXXX")"
  CLEANUP_TMP=1
fi
cleanup() {
  if (( CLEANUP_TMP )) && [[ -d "$BUNDLE_DIR" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$BUNDLE_DIR"
  fi
}
trap cleanup EXIT

MODE="${FSS_NATIVE_EXECUTION_MODE:-live_native}"
EXTRA_RUN=()
EXTRA_VER=()
if [[ "$MODE" == "harness_self_test" ]]; then
  EXTRA_RUN+=(--execution-mode harness_self_test --simulated-host-triple x86_64-pc-windows-msvc)
else
  EXTRA_RUN+=(--execution-mode live_native)
  EXTRA_VER+=(--require-live-native-host)
fi

python3 "$ROOT/scripts/ql_native_lane.py" run \
  --repo-root "$ROOT" \
  --lane-id QL-WINDOWS-001 \
  --target x86_64-pc-windows-msvc \
  --bundle-dir "$BUNDLE_DIR" \
  --host-id "${FSS_DSR_HOST_ID:-local-windows-x86_64-host}" \
  --seed "${FSS_NATIVE_SEED:-20260831}" \
  "${EXTRA_RUN[@]}" > /dev/null

python3 "$ROOT/scripts/ql_native_lane.py" verify-bundle --lane-id QL-WINDOWS-001 --bundle-dir "$BUNDLE_DIR" "${EXTRA_VER[@]}" > /dev/null
printf 'QL-WINDOWS-001 verified (scope=windows-x86_64, mode=%s, bundle=%s)\n' "$MODE" "$BUNDLE_DIR"
