#!/usr/bin/env bash
# FSS-038 (fss-x4a.10.1): Pure-Rust UVC 1.5 descriptor parser, Linux sysfs video4linux
# enumeration, audio-off proof (INV-008), serial-hash privacy, and negative-evidence E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/fss_038_uvc_enumeration.sh"
e2e_init "fss_038_uvc_enumeration" "fss-x4a.10.1" "$@"

e2e_cargo_test "fss-reference" "fss_038_uvc_enumeration"
e2e_summary
