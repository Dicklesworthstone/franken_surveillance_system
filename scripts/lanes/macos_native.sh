#!/usr/bin/env bash
# QL-MACOS-001 uses the same live verification and rehearsal policy as QL-NATIVE-001.
set -Eeuo pipefail
export FSS_NATIVE_BUNDLE_DIR="${FSS_MACOS_NATIVE_BUNDLE_DIR:-}"
exec bash "$(dirname "${BASH_SOURCE[0]}")/native.sh" QL-MACOS-001 aarch64-apple-darwin local-darwin-arm64-host
