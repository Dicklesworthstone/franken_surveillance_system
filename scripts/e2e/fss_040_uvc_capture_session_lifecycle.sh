#!/usr/bin/env bash
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

e2e_init "fss_040_uvc_capture_session_lifecycle" "fss-x4a.10.3" "$@"
e2e_cargo_test "fss-reference" "fss_040_uvc_capture_session_lifecycle"
e2e_summary
