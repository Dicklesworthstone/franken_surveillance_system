#!/usr/bin/env bash
# QL-LINUX-001 uses the same live verification and rehearsal policy as QL-NATIVE-001.
set -Eeuo pipefail
export FSS_NATIVE_BUNDLE_DIR="${FSS_LINUX_NATIVE_BUNDLE_DIR:-}"
exec bash "$(dirname "${BASH_SOURCE[0]}")/native.sh" QL-LINUX-001 x86_64-unknown-linux-gnu local-linux-x86_64-host
