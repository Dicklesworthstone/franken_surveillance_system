#!/usr/bin/env bash
# Shared native RTSP operator integration regression runner (FSS-193).
set -euo pipefail
shopt -s nullglob

cd "$(dirname "$0")/.."

TOOLCHAIN="${FSS_TOOLCHAIN:-+nightly-2026-08-31}"
targets=()
for source in crates/fss-cli/tests/*rtsp*.rs; do
  targets+=(--test "$(basename "$source" .rs)")
done
if (( ${#targets[@]} == 0 )); then
  echo 'No RTSP integration targets found' >&2
  exit 1
fi
cargo "${TOOLCHAIN}" test --locked --offline --no-fail-fast -p fss-cli "${targets[@]}"
