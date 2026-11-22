#!/usr/bin/env bash
# QL-SECURITY-001 (`fss-x4a.29.18`) reusable security/privacy qualification lane.
# Invoked directly, via scripts/qualify.sh, DSR, or portable workflow specs.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

BUNDLE_DIR="${FSS_SECURITY_BUNDLE_DIR:-}"
CLEANUP_TMP=0
if [[ -z "$BUNDLE_DIR" ]]; then
  BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fss-ql-security-001.XXXXXX")"
  CLEANUP_TMP=1
fi
cleanup() {
  if (( CLEANUP_TMP )) && [[ -d "$BUNDLE_DIR" ]]; then
    python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)' "$BUNDLE_DIR"
  fi
}
trap cleanup EXIT

EXTRA_ARGS=()
if [[ "${FSS_SECURITY_STATIC_TREE_AUDITS:-0}" == "1" ]]; then
  EXTRA_ARGS+=(--with-static-tree-audits)
fi

python3 "$ROOT/scripts/ql_security_lane.py" run \
  --repo-root "$ROOT" \
  --bundle-dir "$BUNDLE_DIR" \
  --host-id "${FSS_DSR_HOST_ID:-local-controlled-host}" \
  --target "${FSS_TARGET_TRIPLE:-x86_64-unknown-linux-gnu}" \
  --privacy-profile "${FSS_PRIVACY_PROFILE:-residential-strict}" \
  --seed "${FSS_SECURITY_SEED:-20260831}" \
  "${EXTRA_ARGS[@]}" > /dev/null

python3 "$ROOT/scripts/ql_security_lane.py" verify-bundle --bundle-dir "$BUNDLE_DIR" > /dev/null
printf 'QL-SECURITY-001 verified (bundle=%s)\n' "$BUNDLE_DIR"
