#!/usr/bin/env bash
# Shared direct entrypoint for QL-NATIVE-001 and the three platform lanes.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
LANE_ID="${1:-QL-NATIVE-001}"
TARGET="${2:-${FSS_TARGET_TRIPLE:-${CARGO_BUILD_TARGET:-}}}"
if [[ -z "$TARGET" ]]; then
  TARGET="$(python3 -B -c 'import sys; sys.path.insert(0, "scripts"); import ql_native_lane as q; print(q.detect_host_triple())')"
fi
MODE="${FSS_NATIVE_EXECUTION_MODE:-live_native}"
case "$MODE" in
  harness_self_test) EXTRA_RUN=(--simulated-host-triple "$TARGET") ;;
  live_native)
    if [[ "${FSS_NATIVE_EXECUTE_CARGO:-1}" != 1 ||
          "${FSS_TARGET_TRIPLE:-$TARGET}" != "$TARGET" ||
          "${CARGO_BUILD_TARGET:-$TARGET}" != "$TARGET" ]]; then
      printf '%s requires a live Cargo build for %s\n' "$LANE_ID" "$TARGET" >&2
      exit 4
    fi
    EXTRA_RUN=(--execute-cargo)
    ;;
  *) printf 'Invalid native execution mode\n' >&2; exit 4 ;;
esac

BUNDLE_DIR="${FSS_NATIVE_BUNDLE_DIR:-}"
if [[ -z "$BUNDLE_DIR" ]]; then
  BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-ql-native.XXXXXXXX")"
  if [[ "$MODE" == harness_self_test ]]; then
    trap 'python3 -B -c "import shutil, sys; shutil.rmtree(sys.argv[1])" "$BUNDLE_DIR"' EXIT
  else
    printf '%s retaining native diagnostics in %s\n' "$LANE_ID" "$BUNDLE_DIR" >&2
  fi
fi

python3 -B "$ROOT/scripts/ql_native_lane.py" run \
  --repo-root "$ROOT" --lane-id "$LANE_ID" --target "$TARGET" \
  --bundle-dir "$BUNDLE_DIR" --host-id "${FSS_DSR_HOST_ID:-${3:-local-controlled-host}}" \
  --seed "${FSS_NATIVE_SEED:-20260831}" --execution-mode "$MODE" "${EXTRA_RUN[@]}" > /dev/null

verify=(verify-bundle --lane-id "$LANE_ID" --bundle-dir "$BUNDLE_DIR")
if [[ "$MODE" == live_native ]]; then
  verify+=(--require-live-native-host)
fi
python3 -B "$ROOT/scripts/ql_native_lane.py" "${verify[@]}"
printf '%s verified (target=%s, mode=%s, bundle=%s)\n' "$LANE_ID" "$TARGET" "$MODE" "$BUNDLE_DIR"
