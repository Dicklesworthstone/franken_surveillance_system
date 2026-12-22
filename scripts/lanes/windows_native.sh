#!/usr/bin/env bash
# QL-WINDOWS-001 uses the same live verification and rehearsal policy as QL-NATIVE-001.
set -Eeuo pipefail
export FSS_NATIVE_BUNDLE_DIR="${FSS_WINDOWS_NATIVE_BUNDLE_DIR:-}"
exec bash "$(dirname "${BASH_SOURCE[0]}")/native.sh" QL-WINDOWS-001 x86_64-pc-windows-msvc local-windows-x86_64-host
